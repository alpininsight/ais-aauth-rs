//! Token issuance bounds, resource tokens, delegation, missions and
//! revocation.
//!
//! Ported from the Python reference 0.5.0 (tests/test_draft11.py: bounded
//! expiry, resource token binding and error codes, mission terminated,
//! single-level sub-agents, upstream federation, revocation store, cascade
//! and signed revocation handler, mission approval hash) and the JS
//! `verify-token` clock-skew check.
mod common;

use ais_aauth::{
    AuthTokenParams, ErrorCode, HttpResponse, IssuedToken, Jwk, Jwks, MissionAction,
    PersonTokenParams, RecipientRole, ResourceTokenParams, ResourceTokenValidation,
    RevocationChecker, RevocationManager, RevocationReply, RevocationRole, RevocationStore,
    SigningKey, TokenBuilder, TokenType, TokenValidation, UpstreamValidation, bounded_exp,
    build_mission_approval, create_auth_token, create_person_token, create_resource_token,
    decode_unverified, interpret_revocation_response, mission_request, parse_mission_approval,
    sign_revocation_request, token_needs_refresh, verify_resource_token, verify_subagent_token,
    verify_token, verify_token_with, verify_upstream_token,
};
use common::{AGENT_SERVER, NOW, PERSON_SERVER, Setup};
use serde_json::{Map, Value, json};

const RESOURCE: &str = "https://resource.example";
const ACCESS_SERVER: &str = "https://as.example";

fn resource_key() -> SigningKey {
    SigningKey::from_ed25519_seed(&[3; 32])
}

fn access_key() -> SigningKey {
    SigningKey::from_ed25519_seed(&[4; 32])
}

fn jwks(key: &SigningKey, kid: &str) -> Jwks {
    let mut jwk = key.public_jwk();
    jwk.kid = Some(kid.into());
    Jwks::new([jwk])
}

fn setup() -> Setup {
    Setup::new(SigningKey::from_ed25519_seed(&[9; 32]))
}

fn all_keys(s: &Setup) -> impl Fn(&str, &str, Option<&str>) -> Option<Jwks> + use<> {
    common::resolver(vec![
        (AGENT_SERVER, jwks(&s.agent_server, "as-1")),
        (PERSON_SERVER, jwks(&s.person_server, "ps-1")),
        (RESOURCE, jwks(&resource_key(), "rs-1")),
        (ACCESS_SERVER, jwks(&access_key(), "aa-1")),
    ])
}

fn claims(token: &str) -> Map<String, Value> {
    decode_unverified(token).unwrap().claims
}

fn agent_jkt(s: &Setup) -> String {
    s.agent.public_jwk().thumbprint().unwrap()
}

#[test]
fn bounded_exp_takes_the_smallest_bound() {
    assert_eq!(bounded_exp(NOW, None, &[]).unwrap(), NOW + 3600);
    assert_eq!(bounded_exp(NOW, Some(NOW + 9999), &[]).unwrap(), NOW + 3600);
    assert_eq!(
        bounded_exp(NOW, Some(NOW + 900), &[Some(NOW + 600), None]).unwrap(),
        NOW + 600
    );
    let err = bounded_exp(NOW, None, &[Some(NOW)]).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ExpiredJwt);
}

#[test]
fn token_refresh_margin() {
    let c = json!({"exp": NOW + 299}).as_object().unwrap().clone();
    assert!(token_needs_refresh(&c, NOW, 300));
    let c = json!({"exp": NOW + 300}).as_object().unwrap().clone();
    assert!(!token_needs_refresh(&c, NOW, 300));
    assert!(token_needs_refresh(&Map::new(), NOW, 300));
}

#[test]
fn auth_token_is_bounded_by_its_dependencies() {
    let s = setup();
    let cnf = s.agent.public_jwk();
    let mut p = AuthTokenParams::new(
        PERSON_SERVER,
        RESOURCE,
        PERSON_SERVER,
        "user-1",
        &cnf,
        NOW + 500,
        NOW + 400,
        NOW,
    );
    p.dwk = "aauth-person.json";
    p.scope = Some("data.read");
    p.jti = Some("at-9");
    let token = create_auth_token(&p, &s.person_server, "ps-1").unwrap();
    let c = claims(&token);
    assert_eq!(c["exp"], NOW + 400);
    assert_eq!(c["ps"], PERSON_SERVER);
    let validation = TokenValidation {
        expected_type: Some(TokenType::Auth),
        expected_audience: Some(RESOURCE.into()),
        now: Some(NOW),
        ..TokenValidation::default()
    };
    verify_token(&token, &all_keys(&s), &validation).unwrap();

    // A person server must bound a mission token by the mission.
    let hash = "a".repeat(43);
    p.mission_s256 = Some(&hash);
    assert!(create_auth_token(&p, &s.person_server, "ps-1").is_err());
    p.mission_exp = Some(NOW + 100);
    let c = claims(&create_auth_token(&p, &s.person_server, "ps-1").unwrap());
    assert_eq!(c["exp"], NOW + 100);

    // PS-issued tokens need ps == iss; unknown dwk is rejected.
    p.person_server = "https://other-ps.example";
    assert!(create_auth_token(&p, &s.person_server, "ps-1").is_err());
    p.person_server = PERSON_SERVER;
    p.dwk = "aauth-agent.json";
    assert!(create_auth_token(&p, &s.person_server, "ps-1").is_err());
}

#[test]
fn person_token_requires_mission_bound_and_has_no_scope() {
    let s = setup();
    let cnf = s.agent.public_jwk();
    let mut p = PersonTokenParams::new(PERSON_SERVER, RESOURCE, "user-1", &cnf, NOW + 50, NOW);
    p.jti = Some("pt-9");
    let c = claims(&create_person_token(&p, &s.person_server, "ps-1").unwrap());
    assert_eq!(c["exp"], NOW + 50);
    assert!(!c.contains_key("scope"));
    let hash = "b".repeat(43);
    p.mission_s256 = Some(&hash);
    assert!(create_person_token(&p, &s.person_server, "ps-1").is_err());
    p.agent_exp = NOW;
    p.mission_exp = Some(NOW + 10);
    let err = create_person_token(&p, &s.person_server, "ps-1").unwrap_err();
    assert_eq!(err.code(), ErrorCode::ExpiredJwt);
}

#[test]
fn iat_in_the_future_is_clock_skew() {
    let s = setup();
    let token = TokenBuilder::person(PERSON_SERVER)
        .subject("user-1")
        .audience(RESOURCE)
        .jti("pt-f")
        .lifetime(NOW + 120, NOW + 600)
        .confirmation_key(&s.agent.public_jwk())
        .sign(&s.person_server, "ps-1")
        .unwrap();
    let mut validation = TokenValidation {
        now: Some(NOW),
        ..TokenValidation::default()
    };
    let err = verify_token(&token, &all_keys(&s), &validation).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ClockSkew);
    validation.max_clock_skew = Some(180);
    verify_token(&token, &all_keys(&s), &validation).unwrap();
}

#[test]
fn revocation_checker_rejects_revoked_tokens() {
    let s = setup();
    let token = s.person_token(&[]);
    let revoked = |iss: &str, jti: &str| iss == PERSON_SERVER && jti == "pt-1";
    let validation = TokenValidation {
        now: Some(NOW),
        ..TokenValidation::default()
    };
    let err = verify_token_with(&token, &all_keys(&s), &validation, Some(&revoked)).unwrap_err();
    assert_eq!(err.code(), ErrorCode::RevokedJwt);
    // Keyed by issuer, never jti alone.
    let other = |iss: &str, jti: &str| iss == "https://x.example" && jti == "pt-1";
    verify_token_with(&token, &all_keys(&s), &validation, Some(&other)).unwrap();
}

fn resource_token(s: &Setup, presented: &str, aud: &str) -> String {
    let jkt = agent_jkt(s);
    let mut p = ResourceTokenParams::new(RESOURCE, aud, &jkt, presented, NOW);
    p.scope = Some("data.read");
    p.jti = Some("rt-1");
    create_resource_token(&p, &all_keys(s), None, &resource_key(), "rs-1").unwrap()
}

#[test]
fn resource_token_binds_the_presented_token() {
    let s = setup();
    let presented = s.person_token(&[("tenant", json!("t1"))]);
    let rt = resource_token(&s, &presented, PERSON_SERVER);
    let c = claims(&rt);
    assert_eq!(c["ps"], PERSON_SERVER);
    assert_eq!(c["sub"], "user-1");
    assert_eq!(c["presented_jti"], "pt-1");
    assert_eq!(c["tenant"], "t1");
    assert_eq!(c["exp"], NOW + 300);
    let jkt = agent_jkt(&s);
    let v = ResourceTokenValidation {
        expected_audience: Some(PERSON_SERVER),
        expected_person_server: Some(PERSON_SERVER),
        expected_agent_jkt: Some(&jkt),
        now: NOW,
        ..ResourceTokenValidation::default()
    };
    verify_resource_token(&rt, &presented, &all_keys(&s), &v).unwrap();

    // A different presented token breaks the binding.
    let other = s.auth_token("data.read");
    let err = verify_resource_token(&rt, &other, &all_keys(&s), &v).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidResourceToken);

    // Wrong agent key.
    let v2 = ResourceTokenValidation {
        expected_agent_jkt: Some("nope"),
        ..v
    };
    let err = verify_resource_token(&rt, &presented, &all_keys(&s), &v2).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidResourceToken);
}

#[test]
fn resource_token_error_codes() {
    let s = setup();
    let presented = s.person_token(&[]);
    let rt = resource_token(&s, &presented, PERSON_SERVER);
    let late = ResourceTokenValidation {
        now: NOW + 301,
        ..ResourceTokenValidation::default()
    };
    let err = verify_resource_token(&rt, &presented, &all_keys(&s), &late).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ExpiredResourceToken);

    let revoked = |_: &str, jti: &str| jti == "rt-1";
    let v = ResourceTokenValidation {
        revocation: Some(&revoked),
        now: NOW,
        ..ResourceTokenValidation::default()
    };
    let err = verify_resource_token(&rt, &presented, &all_keys(&s), &v).unwrap_err();
    assert_eq!(err.code(), ErrorCode::RevokedResourceToken);

    let revoked_pt = |_: &str, jti: &str| jti == "pt-1";
    let v = ResourceTokenValidation {
        revocation: Some(&revoked_pt),
        now: NOW,
        ..ResourceTokenValidation::default()
    };
    let err = verify_resource_token(&rt, &presented, &all_keys(&s), &v).unwrap_err();
    assert_eq!(err.code(), ErrorCode::RevokedPresentedToken);

    // An agent token is not a presented token.
    let jkt = agent_jkt(&s);
    let agent = s.agent_token();
    let p = ResourceTokenParams::new(RESOURCE, PERSON_SERVER, &jkt, &agent, NOW);
    let err = create_resource_token(&p, &all_keys(&s), None, &resource_key(), "rs-1").unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidPresentedToken);
    // A presented token bound to another key.
    let p = ResourceTokenParams::new(RESOURCE, PERSON_SERVER, "other-jkt", &presented, NOW);
    let err = create_resource_token(&p, &all_keys(&s), None, &resource_key(), "rs-1").unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidPresentedToken);
}

#[test]
fn person_server_checks_the_mission() {
    let s = setup();
    let hash = "c".repeat(43);
    let presented = s.person_token(&[("mission_s256", json!(hash))]);
    let rt = resource_token(&s, &presented, PERSON_SERVER);
    assert_eq!(claims(&rt)["mission_s256"], hash.as_str());
    let base = ResourceTokenValidation {
        expected_audience: Some(PERSON_SERVER),
        expected_person_server: Some(PERSON_SERVER),
        now: NOW,
        ..ResourceTokenValidation::default()
    };
    let err = verify_resource_token(&rt, &presented, &all_keys(&s), &base).unwrap_err();
    assert_eq!(err.code(), ErrorCode::MissionTerminated);
    let inactive = |_: &str| false;
    let v = ResourceTokenValidation {
        mission: Some(&inactive),
        ..base
    };
    assert_eq!(
        verify_resource_token(&rt, &presented, &all_keys(&s), &v)
            .unwrap_err()
            .code(),
        ErrorCode::MissionTerminated
    );
    let active = |m: &str| m == "c".repeat(43);
    let v = ResourceTokenValidation {
        mission: Some(&active),
        expected_audience: Some(PERSON_SERVER),
        expected_person_server: Some(PERSON_SERVER),
        now: NOW,
        ..ResourceTokenValidation::default()
    };
    verify_resource_token(&rt, &presented, &all_keys(&s), &v).unwrap();
}

fn agent_token(s: &Setup, sub: &str, jti: &str, key: &Jwk, parent: Option<&str>) -> String {
    let mut b = TokenBuilder::agent(AGENT_SERVER)
        .subject(sub)
        .jti(jti)
        .lifetime(NOW - 10, NOW + 3600)
        .confirmation_key(key);
    if let Some(p) = parent {
        b = b.claim("parent_agent", p.into());
    }
    b.sign(&s.agent_server, "as-1").unwrap()
}

#[test]
fn subagent_is_single_level_with_its_own_key() {
    let s = setup();
    let parent = s.agent_token();
    let child_key = SigningKey::from_ed25519_seed(&[10; 32]).public_jwk();
    let parent_sub = "aauth:assistant@agent.example";
    let child = agent_token(
        &s,
        "aauth:helper@agent.example",
        "c-1",
        &child_key,
        Some(parent_sub),
    );
    let v = verify_subagent_token(&parent, &child, &all_keys(&s), NOW).unwrap();
    assert_eq!(v.subject(), Some("aauth:helper@agent.example"));

    let same_key = agent_token(
        &s,
        "aauth:helper@agent.example",
        "c-2",
        &s.agent.public_jwk(),
        Some(parent_sub),
    );
    let err = verify_subagent_token(&parent, &same_key, &all_keys(&s), NOW).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSubagentToken);

    let grandchild = agent_token(
        &s,
        "aauth:deep@agent.example",
        "c-3",
        &SigningKey::from_ed25519_seed(&[11; 32]).public_jwk(),
        Some("aauth:helper@agent.example"),
    );
    let err = verify_subagent_token(&child, &grandchild, &all_keys(&s), NOW).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSubagentToken);

    let unrelated = agent_token(
        &s,
        "aauth:helper@agent.example",
        "c-4",
        &child_key,
        Some("aauth:x@agent.example"),
    );
    let err = verify_subagent_token(&parent, &unrelated, &all_keys(&s), NOW).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSubagentToken);
}

fn upstream_auth(s: &Setup, issuer: &str, key: &SigningKey, kid: &str, jti: &str) -> String {
    let dwk = if issuer == PERSON_SERVER {
        "aauth-person.json"
    } else {
        "aauth-access.json"
    };
    TokenBuilder::new(TokenType::Auth, issuer, dwk)
        .subject("user-1")
        .audience(AGENT_SERVER)
        .claim("ps", PERSON_SERVER.into())
        .jti(jti)
        .lifetime(NOW - 10, NOW + 600)
        .confirmation_key(&s.agent.public_jwk())
        .sign(key, kid)
        .unwrap()
}

#[test]
fn upstream_tokens_must_be_federated() {
    let s = setup();
    let intermediary = s.agent_token();
    let from_ps = upstream_auth(&s, PERSON_SERVER, &s.person_server, "ps-1", "u-1");
    let v = UpstreamValidation {
        person_server: PERSON_SERVER,
        now: NOW,
        ..UpstreamValidation::default()
    };
    verify_upstream_token(&from_ps, &intermediary, &all_keys(&s), &v).unwrap();

    let from_as = upstream_auth(&s, ACCESS_SERVER, &access_key(), "aa-1", "u-2");
    let err = verify_upstream_token(&from_as, &intermediary, &all_keys(&s), &v).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidUpstreamToken);
    let trusted = [ACCESS_SERVER];
    let v2 = UpstreamValidation {
        trusted_access_servers: &trusted,
        ..UpstreamValidation::default()
    };
    let v2 = UpstreamValidation {
        person_server: PERSON_SERVER,
        now: NOW,
        ..v2
    };
    verify_upstream_token(&from_as, &intermediary, &all_keys(&s), &v2).unwrap();
    // An access server recipient does not apply the federation rule.
    let v3 = UpstreamValidation {
        person_server: PERSON_SERVER,
        recipient_role: Some(RecipientRole::AccessServer),
        now: NOW,
        ..UpstreamValidation::default()
    };
    verify_upstream_token(&from_as, &intermediary, &all_keys(&s), &v3).unwrap();

    let wrong_ps = UpstreamValidation {
        person_server: "https://other.example",
        now: NOW,
        ..UpstreamValidation::default()
    };
    assert_eq!(
        verify_upstream_token(&from_ps, &intermediary, &all_keys(&s), &wrong_ps)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidUpstreamToken
    );
    let late = UpstreamValidation {
        person_server: PERSON_SERVER,
        now: NOW + 601,
        ..UpstreamValidation::default()
    };
    assert_eq!(
        verify_upstream_token(&from_ps, &intermediary, &all_keys(&s), &late)
            .unwrap_err()
            .code(),
        ErrorCode::ExpiredUpstreamToken
    );
    // The intermediary agent token itself is not an upstream token.
    assert_eq!(
        verify_upstream_token(&intermediary, &intermediary, &all_keys(&s), &v)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidUpstreamToken
    );
}

#[test]
fn mission_approval_round_trip() {
    let mission = json!({"purpose": "book a trip", "ünicode": "ok"});
    let approval = build_mission_approval(
        mission.as_object().unwrap(),
        Some(json!(["data.read"])),
        None,
    )
    .unwrap();
    let parsed = parse_mission_approval(&approval).unwrap();
    assert_eq!(parsed.mission_s256, approval["s256"].as_str().unwrap());
    assert_eq!(Value::Object(parsed.mission), mission);
    assert_eq!(parsed.capabilities, json!(["data.read"]));
    assert_eq!(parsed.person_tokens, json!({}));

    let mut tampered = approval.clone();
    tampered.insert("s256".into(), json!("A".repeat(43)));
    assert!(parse_mission_approval(&tampered).is_err());
    let bad = json!({"approver": "x"});
    assert!(build_mission_approval(bad.as_object().unwrap(), None, None).is_err());

    let s256 = parsed.mission_s256;
    let (url, body) = mission_request(
        "https://ps.example/missions/",
        &s256,
        MissionAction::Completion,
        Map::new(),
    )
    .unwrap();
    assert_eq!(url, format!("https://ps.example/missions/{s256}"));
    assert_eq!(body["action"], "completion");
    assert!(
        mission_request(
            "http://ps.example/m",
            &s256,
            MissionAction::Update,
            Map::new()
        )
        .is_err()
    );
    assert!(
        mission_request(
            "https://ps.example/m",
            "short",
            MissionAction::Update,
            Map::new()
        )
        .is_err()
    );
}

thread_local! {
    static CLOCK: std::cell::Cell<i64> = const { std::cell::Cell::new(NOW) };
}

fn clock() -> i64 {
    CLOCK.with(std::cell::Cell::get)
}

#[test]
fn revocation_store_is_issuer_scoped_and_expires() {
    let mut store = RevocationStore::new().with_clock(clock);
    store.record(PERSON_SERVER, "j1", NOW + 10).unwrap();
    assert!(store.is_revoked(PERSON_SERVER, "j1"));
    assert!(!store.is_revoked(ACCESS_SERVER, "j1"));
    assert!(store.record("not a server", "j1", NOW).is_err());
    assert!(store.record(PERSON_SERVER, "", NOW).is_err());
    CLOCK.with(|c| c.set(NOW + 11));
    assert!(!store.is_revoked(PERSON_SERVER, "j1"));
    CLOCK.with(|c| c.set(NOW));
}

fn issued(iss: &str, jti: &str, recipients: &[&str], deps: &[(&str, &str)]) -> IssuedToken {
    let c = json!({"iss": iss, "jti": jti, "exp": NOW + 600});
    IssuedToken::from_claims(c.as_object().unwrap(), recipients, deps, None).unwrap()
}

#[test]
fn revocation_cascades_and_reports_downstream() {
    let store = RevocationStore::new().with_clock(clock);
    let mut m = RevocationManager::new(
        ACCESS_SERVER,
        RevocationRole::AccessServer,
        store,
        [PERSON_SERVER],
    )
    .unwrap();
    m.store_mut().record_issued(issued(
        ACCESS_SERVER,
        "as-at-1",
        &["https://r1.example", "https://r2.example"],
        &[(PERSON_SERVER, "pt-1")],
    ));
    m.store_mut().record_issued(issued(
        ACCESS_SERVER,
        "as-at-2",
        &["https://r3.example"],
        &[(ACCESS_SERVER, "as-at-1")],
    ));
    let mut sent = Vec::new();
    let mut send = |r: &str, jti: &str, _exp: i64| {
        sent.push((r.to_owned(), jti.to_owned()));
        if r == "https://r2.example" {
            json!({"error": "revocation_unsupported"})
                .as_object()
                .unwrap()
                .clone()
        } else if r == "https://r3.example" {
            json!({"error": "weird"}).as_object().unwrap().clone()
        } else {
            Map::new()
        }
    };
    let report = m
        .revoke(PERSON_SERVER, "pt-1", NOW + 600, &mut send)
        .unwrap();
    assert_eq!(
        Value::Object(report),
        json!({"downstream": [
            {"recipient": "https://r1.example"},
            {"recipient": "https://r2.example", "error": "revocation_unsupported"},
            {"recipient": "https://r3.example", "error": "revocation_unavailable"}
        ]})
    );
    assert_eq!(sent.len(), 3);
    assert!(m.store().is_revoked(ACCESS_SERVER, "as-at-1"));
    assert!(m.store().is_revoked(ACCESS_SERVER, "as-at-2"));

    let mut never = |_: &str, _: &str, _: i64| -> Map<String, Value> { panic!("no send") };
    let err = m
        .revoke(ACCESS_SERVER, "x", NOW + 60, &mut never)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::UnsupportedIss);
    let err = m
        .revoke(PERSON_SERVER, "x", NOW + 86_401, &mut never)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidRequest);
}

#[test]
fn person_server_cascades_by_agent_identity() {
    let store = RevocationStore::new().with_clock(clock);
    let mut m = RevocationManager::new(
        PERSON_SERVER,
        RevocationRole::PersonServer,
        store,
        [AGENT_SERVER],
    )
    .unwrap();
    let agent = json!({"iss": AGENT_SERVER, "jti": "agent-1", "sub": "aauth:a@agent.example", "exp": NOW + 600});
    m.store_mut()
        .record_agent(agent.as_object().unwrap())
        .unwrap();
    let c = json!({"iss": PERSON_SERVER, "jti": "pt-7", "exp": NOW + 300});
    m.store_mut().record_issued(
        IssuedToken::from_claims(
            c.as_object().unwrap(),
            &[RESOURCE],
            &[],
            Some((AGENT_SERVER, "aauth:a@agent.example")),
        )
        .unwrap(),
    );
    let mut send = |_: &str, _: &str, _: i64| Map::new();
    let report = m
        .revoke(AGENT_SERVER, "agent-1", NOW + 600, &mut send)
        .unwrap();
    assert!(report.is_empty(), "a person server returns an empty body");
    assert!(m.store().is_revoked(PERSON_SERVER, "pt-7"));
}

#[test]
fn signed_revocation_request_is_handled() {
    let s = setup();
    let request = sign_revocation_request(
        "https://ps.example/revoke",
        "agent-1",
        NOW + 600,
        &s.agent_server,
        AGENT_SERVER,
        "as-1",
        "aauth-agent.json",
        NOW,
    )
    .unwrap();
    assert_eq!(
        request.body.as_deref(),
        Some(br#"{"exp":1800000600,"jti":"agent-1"}"#.as_slice())
    );
    let store = RevocationStore::new().with_clock(clock);
    let mut m = RevocationManager::new(
        PERSON_SERVER,
        RevocationRole::PersonServer,
        store,
        [AGENT_SERVER],
    )
    .unwrap();
    let mut send = |_: &str, _: &str, _: i64| Map::new();
    let response = m.handle_request(&request, &all_keys(&s), NOW, &mut send);
    assert_eq!(response.status, 200);
    assert!(response.body.is_empty());
    assert!(m.store().is_revoked(AGENT_SERVER, "agent-1"));

    // Tampered body: digest mismatch, 401 with Signature-Error.
    let mut tampered = request.clone();
    tampered.body = Some(br#"{"exp":1800000600,"jti":"other"}"#.to_vec());
    let response = m.handle_request(&tampered, &all_keys(&s), NOW, &mut send);
    assert_eq!(response.status, 401);
    assert!(response.header("signature-error").is_some());

    // A server the manager does not accept: 403 unsupported_iss.
    let rs = sign_revocation_request(
        "https://ps.example/revoke",
        "x",
        NOW + 60,
        &resource_key(),
        RESOURCE,
        "rs-1",
        "aauth-resource.json",
        NOW,
    )
    .unwrap();
    let response = m.handle_request(&rs, &all_keys(&s), NOW, &mut send);
    assert_eq!(response.status, 403);
    assert_eq!(response.json_object()["error"], "unsupported_iss");

    // A jwt-scheme (agent) signature is not a server revocation.
    let agent_request = s.request(&s.agent_token());
    let response = m.handle_request(&agent_request, &all_keys(&s), NOW, &mut send);
    assert_eq!(response.status, 401);
    assert!(
        response
            .header("signature-error")
            .unwrap()
            .contains("unsupported_scheme")
    );
}

#[test]
fn revocation_responses_are_interpreted() {
    let endpoint = "https://ps.example/revoke";
    let done = |r: RevocationReply| match r {
        RevocationReply::Done(m) => Value::Object(m),
        RevocationReply::Pending { location } => json!({"pending": location}),
    };
    assert_eq!(
        done(interpret_revocation_response(
            endpoint,
            &HttpResponse::new(200)
        )),
        json!({})
    );
    let ok = HttpResponse::new(200)
        .with_json(&json!({"downstream": [{"recipient": "https://r.example"}]}));
    assert_eq!(
        done(interpret_revocation_response(endpoint, &ok))["downstream"][0]["recipient"],
        "https://r.example"
    );
    let bad = HttpResponse::new(200).with_json(&json!({"downstream": [{"recipient": 1}]}));
    assert_eq!(
        done(interpret_revocation_response(endpoint, &bad)),
        json!({"error": "revocation_unavailable"})
    );
    let unsupported = HttpResponse::new(403).with_json(&json!({"error": "unsupported_iss"}));
    assert_eq!(
        done(interpret_revocation_response(endpoint, &unsupported)),
        json!({"error": "revocation_unsupported"})
    );
    let pending = HttpResponse::new(202).with_header("Location", "/pending/1");
    assert_eq!(
        done(interpret_revocation_response(endpoint, &pending)),
        json!({"pending": "https://ps.example/pending/1"})
    );
    let foreign = HttpResponse::new(202).with_header("Location", "https://evil.example/p");
    assert_eq!(
        done(interpret_revocation_response(endpoint, &foreign)),
        json!({"error": "revocation_unavailable"})
    );
    assert_eq!(
        done(interpret_revocation_response(
            endpoint,
            &HttpResponse::new(500)
        )),
        json!({"error": "revocation_unavailable"})
    );
}
