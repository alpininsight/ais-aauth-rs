//! Agent side: signing, credential choice, deferred responses, the
//! polling state machine and the person server exchanges.
//!
//! Ported from the Python reference 0.5.0 (tests/test_draft11.py and
//! tests/test_poller.py: 429 backoff, 503 Retry-After, terminal status
//! mapping, same-origin Location, interaction prompted once,
//! clarification response, max polls, request mode detection, returned
//! auth token bindings, person token lifetime) and the JS
//! `@aauth/agent` deferred handling.
mod common;

use ais_aauth::{
    AAuthChallenge, AgentRequestSigner, AuthTokenParams, Credentials, ErrorCode, HttpResponse,
    Jwks, PendingBody, PendingStatus, PersonServerReply, PersonTokenInput, PersonTokenParams,
    PollInput, PollOptions, PollStep, Poller, Recipient, Requirement, ResourceTokenParams,
    SigningKey, TokenExchangeInput, TokenRequestMode, TokenType, build_person_server_request,
    create_auth_token, create_person_token, create_resource_token, detect_token_request_mode,
    interpret_person_server_response, pending_location, pending_response,
    prepare_person_token_request, prepare_token_exchange, select_credential,
};
use common::{AGENT_SERVER, NOW, PERSON_SERVER, Setup};
use serde_json::{Map, Value, json};

const RESOURCE: &str = "https://resource.example";
const PENDING: &str = "https://ps.example/pending/1";

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn resp(status: u16) -> HttpResponse {
    HttpResponse::new(status)
}

fn step(p: &mut Poller, input: PollInput) -> PollStep {
    p.step(input).unwrap()
}

#[test]
fn poller_backs_off_and_finishes() {
    let mut p = Poller::new(PENDING, PollOptions::default());
    assert_eq!(
        step(&mut p, PollInput::Continue),
        PollStep::Get {
            url: PENDING.into()
        }
    );
    assert_eq!(
        step(&mut p, PollInput::Response(resp(429))),
        PollStep::Sleep { seconds: 10 }
    );
    assert_eq!(
        step(&mut p, PollInput::Continue),
        PollStep::Get {
            url: PENDING.into()
        }
    );
    let busy = resp(503).with_header("Retry-After", "7");
    assert_eq!(
        step(&mut p, PollInput::Response(busy)),
        PollStep::Sleep { seconds: 7 }
    );
    step(&mut p, PollInput::Continue);
    assert_eq!(
        step(&mut p, PollInput::Response(resp(503))),
        PollStep::Sleep { seconds: 20 }
    );
    step(&mut p, PollInput::Continue);
    let pending = resp(202).with_header("Retry-After", "1");
    assert_eq!(
        step(&mut p, PollInput::Response(pending)),
        PollStep::Sleep { seconds: 1 }
    );
    step(&mut p, PollInput::Continue);
    let ok = resp(200).with_json(&json!({"auth_token": "t"}));
    let PollStep::Done(outcome) = step(&mut p, PollInput::Response(ok)) else {
        panic!("expected done")
    };
    assert!(outcome.success);
    assert_eq!(outcome.auth_token.as_deref(), Some("t"));
    assert_eq!(p.polls(), 5);
    assert!(p.step(PollInput::Continue).is_err());
}

#[test]
fn poller_maps_terminal_statuses() {
    for (status, body, code) in [
        (403, json!({}), ErrorCode::Denied),
        (408, json!({}), ErrorCode::Expired),
        (410, json!({}), ErrorCode::InvalidCode),
        (500, json!({}), ErrorCode::ServerError),
        (418, json!({}), ErrorCode::UnexpectedStatus),
        (
            403,
            json!({"error": "abandoned", "detail": "gone"}),
            ErrorCode::Abandoned,
        ),
    ] {
        let mut p = Poller::new(PENDING, PollOptions::default());
        step(&mut p, PollInput::Continue);
        let PollStep::Done(o) = step(&mut p, PollInput::Response(resp(status).with_json(&body)))
        else {
            panic!("expected done")
        };
        assert!(!o.success);
        assert_eq!(o.error, Some(code), "{status}");
    }
}

#[test]
fn poller_limits_polls() {
    let options = PollOptions {
        max_polls: 2,
        ..PollOptions::default()
    };
    let mut p = Poller::new(PENDING, options);
    for _ in 0..2 {
        assert!(matches!(
            step(&mut p, PollInput::Continue),
            PollStep::Get { .. }
        ));
        assert!(matches!(
            step(&mut p, PollInput::Response(resp(202))),
            PollStep::Sleep { .. }
        ));
    }
    let PollStep::Done(o) = step(&mut p, PollInput::Continue) else {
        panic!("expected done")
    };
    assert_eq!(o.error, Some(ErrorCode::MaxPollsExceeded));
}

#[test]
fn poller_follows_same_origin_location_only() {
    let mut p = Poller::new(PENDING, PollOptions::default());
    step(&mut p, PollInput::Continue);
    step(
        &mut p,
        PollInput::Response(resp(202).with_header("Location", "/pending/2")),
    );
    assert_eq!(p.url(), "https://ps.example/pending/2");
    step(&mut p, PollInput::Continue);
    let evil = resp(202).with_header("Location", "https://evil.example/p");
    assert_eq!(
        p.step(PollInput::Response(evil)).unwrap_err().code(),
        ErrorCode::InvalidRequest
    );
    assert!(pending_location(PENDING, "https://ps.example/p#frag").is_err());
    assert!(pending_location(PENDING, "").is_err());
}

#[test]
fn poller_prompts_interaction_once() {
    let challenge = AAuthChallenge::interaction("ABCD-EFGH", Some("https://ps.example/interact"));
    let body = PendingBody {
        requirement: Some("interaction".into()),
        code: Some("ABCD-EFGH".into()),
        ..PendingBody::new(PENDING)
    };
    let first = pending_response(&body, 0, Some(&challenge)).unwrap();
    let mut p = Poller::new(PENDING, PollOptions::default()).with_initial_response(first.clone());
    assert_eq!(
        step(&mut p, PollInput::Continue),
        PollStep::Interaction {
            url: Some("https://ps.example/interact?code=ABCD-EFGH".into()),
            code: "ABCD-EFGH".into()
        }
    );
    assert_eq!(
        step(&mut p, PollInput::Continue),
        PollStep::Sleep { seconds: 0 }
    );
    step(&mut p, PollInput::Continue);
    // The same code again: no second prompt.
    assert_eq!(
        step(&mut p, PollInput::Response(first)),
        PollStep::Sleep { seconds: 0 }
    );
    // "interacting" suppresses the prompt even for a new code.
    step(&mut p, PollInput::Continue);
    let interacting = PendingBody {
        status: Some(PendingStatus::Interacting),
        ..body.clone()
    };
    let c2 = AAuthChallenge::interaction("ZZZZ-ZZZZ", None);
    let r = pending_response(&interacting, 3, Some(&c2)).unwrap();
    assert_eq!(
        step(&mut p, PollInput::Response(r)),
        PollStep::Sleep { seconds: 3 }
    );
    // A bad interaction URL is rejected.
    let bad = HttpResponse::new(202).with_header(
        "AAuth-Requirement",
        r#"requirement=interaction; url="https://ps.example/i?x=1"; code="Q""#,
    );
    let mut p = Poller::new(PENDING, PollOptions::default()).with_initial_response(bad);
    assert!(p.step(PollInput::Continue).is_err());
}

#[test]
fn poller_sends_clarification_answers() {
    let body = PendingBody {
        clarification: Some("Which account?".into()),
        options: vec!["work".into(), "home".into()],
        ..PendingBody::new(PENDING)
    };
    let r = pending_response(
        &body,
        2,
        Some(&AAuthChallenge::new(Requirement::Clarification)),
    )
    .unwrap();
    let mut p = Poller::new(PENDING, PollOptions::default()).with_initial_response(r.clone());
    assert_eq!(
        step(&mut p, PollInput::Continue),
        PollStep::Clarify {
            url: PENDING.into(),
            question: json!("Which account?")
        }
    );
    assert_eq!(
        step(&mut p, PollInput::Answer(Some(json!("work")))),
        PollStep::Post {
            url: PENDING.into(),
            body: json!({"action": "clarification_response", "clarification_response": "work"})
        }
    );
    // The POST answer can complete the request.
    let PollStep::Done(o) = step(
        &mut p,
        PollInput::Response(resp(200).with_json(&json!({"ok": true}))),
    ) else {
        panic!("expected done")
    };
    assert!(o.success);
    // Declining to answer waits.
    let mut p = Poller::new(PENDING, PollOptions::default()).with_initial_response(r);
    step(&mut p, PollInput::Continue);
    assert_eq!(
        step(&mut p, PollInput::Answer(None)),
        PollStep::Sleep { seconds: 2 }
    );
}

#[test]
fn pending_response_headers() {
    let r = pending_response(
        &PendingBody::new(PENDING),
        5,
        Some(&AAuthChallenge::new(Requirement::Approval)),
    )
    .unwrap();
    assert_eq!(r.status, 202);
    assert_eq!(r.header("location").as_deref(), Some(PENDING));
    assert_eq!(r.header("retry-after").as_deref(), Some("5"));
    assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
    assert_eq!(
        r.header("aauth-requirement").as_deref(),
        Some("requirement=approval")
    );
    assert_eq!(r.json_object()["status"], "pending");
    // Token requirements do not belong in a 202.
    assert!(
        pending_response(
            &PendingBody::new(PENDING),
            0,
            Some(&AAuthChallenge::new(Requirement::AgentToken))
        )
        .is_err()
    );
    let parsed = PendingBody::from_value(&json!({"status": "weird", "require": "claims"}));
    assert_eq!(parsed.status, Some(PendingStatus::Pending));
    assert_eq!(parsed.requirement.as_deref(), Some("claims"));
}

#[test]
fn token_request_modes() {
    let m = |v: Value| detect_token_request_mode(&obj(v));
    assert_eq!(
        m(json!({"auth_token": "a", "resource_token": "r"})).unwrap(),
        TokenRequestMode::TokenRefresh
    );
    assert_eq!(
        m(json!({"resource_token": "r", "upstream_token": "u"})).unwrap(),
        TokenRequestMode::CallChaining
    );
    assert_eq!(
        m(json!({"resource_token": "r"})).unwrap(),
        TokenRequestMode::ResourceAccess
    );
    assert_eq!(
        m(json!({"scope": "s", "resource_token": ""})).unwrap(),
        TokenRequestMode::SelfAccess
    );
    assert_eq!(
        m(json!({"scope": ""})).unwrap_err().code(),
        ErrorCode::InvalidRequest
    );
}

#[test]
fn credentials_for_challenges() {
    let held = Credentials {
        agent_token: true,
        person_token: false,
        auth_token: true,
    };
    assert_eq!(
        select_credential(&AAuthChallenge::new(Requirement::AgentToken), held).unwrap(),
        TokenType::Agent
    );
    assert_eq!(
        select_credential(&AAuthChallenge::auth_token("rt"), held).unwrap(),
        TokenType::Auth
    );
    assert_eq!(
        select_credential(&AAuthChallenge::new(Requirement::PersonToken), held)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidRequest
    );
    assert_eq!(
        select_credential(&AAuthChallenge::new(Requirement::Approval), held)
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedRequirement
    );
}

fn jwks(key: &SigningKey, kid: &str) -> Jwks {
    let mut jwk = key.public_jwk();
    jwk.kid = Some(kid.into());
    Jwks::new([jwk])
}

fn resource_key() -> SigningKey {
    SigningKey::from_ed25519_seed(&[3; 32])
}

fn keys(s: &Setup) -> impl Fn(&str, &str, Option<&str>) -> Option<Jwks> + use<> {
    common::resolver(vec![
        (AGENT_SERVER, jwks(&s.agent_server, "as-1")),
        (PERSON_SERVER, jwks(&s.person_server, "ps-1")),
        (RESOURCE, jwks(&resource_key(), "rs-1")),
    ])
}

#[test]
fn signer_covers_the_body_for_servers() {
    let s = Setup::new(SigningKey::from_ed25519_seed(&[9; 32]));
    let agent_token = s.agent_token();
    let signer = AgentRequestSigner::new(s.agent.clone(), Some(&agent_token));
    let mut params = Map::new();
    params.insert("resource".into(), RESOURCE.into());
    let request = build_person_server_request(
        "https://ps.example/person",
        &params,
        &signer,
        &agent_token,
        NOW,
    )
    .unwrap();
    let input = request.header("signature-input").unwrap();
    assert!(input.contains("\"content-digest\"") && input.contains("\"content-type\""));
    let mut plain =
        ais_aauth::HttpRequest::new("POST", "https://resource.example/x").with_body(b"{}".to_vec());
    signer
        .sign(&mut plain, Recipient::Resource, None, NOW, &[])
        .unwrap();
    assert!(
        !plain
            .header("signature-input")
            .unwrap()
            .contains("content-type")
    );
    let bare = AgentRequestSigner::new(s.agent.clone(), None);
    let mut r = ais_aauth::HttpRequest::new("GET", "https://resource.example/x");
    assert!(
        bare.sign(&mut r, Recipient::Resource, None, NOW, &[])
            .is_err()
    );
}

#[test]
fn person_server_replies() {
    let endpoint = "https://ps.example/token";
    assert_eq!(
        interpret_person_server_response(endpoint, &resp(202).with_header("Location", "/p/1"))
            .unwrap(),
        PersonServerReply::Pending {
            location: "https://ps.example/p/1".into()
        }
    );
    let PersonServerReply::Done(body) = interpret_person_server_response(
        endpoint,
        &resp(200).with_json(&json!({"auth_token": "t"})),
    )
    .unwrap() else {
        panic!("done")
    };
    assert_eq!(body["auth_token"], "t");
    let err = interpret_person_server_response(
        endpoint,
        &resp(400).with_json(&json!({"error": "invalid_request"})),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidRequest);
    assert_eq!(
        interpret_person_server_response(endpoint, &resp(502))
            .unwrap_err()
            .code(),
        ErrorCode::ServerError
    );
    assert!(interpret_person_server_response(endpoint, &resp(202)).is_err());
}

struct Flow {
    s: Setup,
    agent_token: String,
    presented: String,
    resource_token: String,
}

fn flow() -> Flow {
    let s = Setup::new(SigningKey::from_ed25519_seed(&[9; 32]));
    let agent_token = s.agent_token();
    let presented = s.person_token(&[]);
    let jkt = s.agent.public_jwk().thumbprint().unwrap();
    let mut p = ResourceTokenParams::new(RESOURCE, PERSON_SERVER, &jkt, &presented, NOW);
    p.jti = Some("rt-1");
    let resource_token =
        create_resource_token(&p, &keys(&s), None, &resource_key(), "rs-1").unwrap();
    Flow {
        s,
        agent_token,
        presented,
        resource_token,
    }
}

fn issue_auth(f: &Flow, exp: Option<i64>, sub: &str) -> String {
    let cnf = f.s.agent.public_jwk();
    let mut p = AuthTokenParams::new(
        PERSON_SERVER,
        RESOURCE,
        PERSON_SERVER,
        sub,
        &cnf,
        NOW + 3600,
        NOW + 600,
        NOW,
    );
    p.dwk = "aauth-person.json";
    p.exp = exp;
    p.jti = Some("at-1");
    create_auth_token(&p, &f.s.person_server, "ps-1").unwrap()
}

#[test]
fn token_exchange_checks_the_returned_auth_token() {
    let f = flow();
    let signer = AgentRequestSigner::new(f.s.agent.clone(), Some(&f.agent_token));
    let input = TokenExchangeInput {
        resource_token: &f.resource_token,
        presented_token: &f.presented,
        agent_token: &f.agent_token,
        resource: RESOURCE,
        person_server: PERSON_SERVER,
        subagent_token: None,
        upstream_token: None,
        extra: Map::new(),
        now: NOW,
    };
    let prepared = prepare_token_exchange(&input, &signer, &keys(&f.s)).unwrap();
    assert_eq!(prepared.params["resource_token"], f.resource_token.as_str());
    assert_eq!(prepared.params["presented_token"], f.presented.as_str());

    let good = issue_auth(&f, None, "user-1");
    let body = obj(json!({"auth_token": good}));
    assert_eq!(prepared.check_auth_token(&body, &keys(&f.s)).unwrap(), good);

    let wrong_sub = issue_auth(&f, None, "user-2");
    let err = prepared
        .check_auth_token(&obj(json!({"auth_token": wrong_sub})), &keys(&f.s))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidResponse);
    assert!(prepared.check_auth_token(&Map::new(), &keys(&f.s)).is_err());

    // A resource token for another key is rejected before sending.
    let other = AgentRequestSigner::new(SigningKey::from_ed25519_seed(&[12; 32]), None);
    assert!(prepare_token_exchange(&input, &other, &keys(&f.s)).is_err());
    // Another resource identifier is rejected.
    let wrong = TokenExchangeInput {
        resource: "https://other.example",
        ..input.clone()
    };
    assert!(prepare_token_exchange(&wrong, &signer, &keys(&f.s)).is_err());
}

#[test]
fn auth_token_must_not_outlive_dependencies() {
    let f = flow();
    let signer = AgentRequestSigner::new(f.s.agent.clone(), Some(&f.agent_token));
    let input = TokenExchangeInput {
        resource_token: &f.resource_token,
        presented_token: &f.presented,
        agent_token: &f.agent_token,
        resource: RESOURCE,
        person_server: PERSON_SERVER,
        subagent_token: None,
        upstream_token: None,
        extra: Map::new(),
        now: NOW,
    };
    let prepared = prepare_token_exchange(&input, &signer, &keys(&f.s)).unwrap();
    // Built with TokenBuilder to bypass the issuer-side bound: exp beyond the presented token.
    let long = ais_aauth::TokenBuilder::auth_from_person_server(PERSON_SERVER)
        .subject("user-1")
        .audience(RESOURCE)
        .jti("at-long")
        .lifetime(NOW - 10, NOW + 3000)
        .confirmation_key(&f.s.agent.public_jwk())
        .sign(&f.s.person_server, "ps-1")
        .unwrap();
    let err = prepared
        .check_auth_token(&obj(json!({"auth_token": long})), &keys(&f.s))
        .unwrap_err();
    assert!(err.to_string().contains("outlives"));
}

#[test]
fn person_token_request_round_trip() {
    let s = Setup::new(SigningKey::from_ed25519_seed(&[9; 32]));
    let agent_token = s.agent_token();
    let signer = AgentRequestSigner::new(s.agent.clone(), Some(&agent_token));
    let input = PersonTokenInput {
        person_server: PERSON_SERVER,
        resource: RESOURCE,
        agent_token: &agent_token,
        subagent_token: None,
        upstream_token: None,
        extra: Map::new(),
        now: NOW,
    };
    let prepared = prepare_person_token_request(&input, &signer, &keys(&s)).unwrap();
    assert_eq!(prepared.params["resource"], RESOURCE);
    let cnf = s.agent.public_jwk();
    let mut p = PersonTokenParams::new(PERSON_SERVER, RESOURCE, "user-1", &cnf, NOW + 3600, NOW);
    p.jti = Some("pt-x");
    let token = create_person_token(&p, &s.person_server, "ps-1").unwrap();
    assert_eq!(
        prepared
            .check_person_token(&obj(json!({"person_token": token})), &keys(&s))
            .unwrap(),
        token
    );

    // A mission the agent did not ask for is rejected.
    let hash = "d".repeat(43);
    p.mission_s256 = Some(&hash);
    p.mission_exp = Some(NOW + 100);
    p.jti = Some("pt-y");
    let with_mission = create_person_token(&p, &s.person_server, "ps-1").unwrap();
    assert!(
        prepared
            .check_person_token(&obj(json!({"person_token": with_mission})), &keys(&s))
            .is_err()
    );

    // A sub-agent token cannot ask directly.
    let child_key = SigningKey::from_ed25519_seed(&[13; 32]);
    let child = ais_aauth::TokenBuilder::agent(AGENT_SERVER)
        .subject("aauth:helper@agent.example")
        .jti("c-1")
        .claim("parent_agent", "aauth:assistant@agent.example".into())
        .lifetime(NOW - 10, NOW + 600)
        .confirmation_key(&child_key.public_jwk())
        .sign(&s.agent_server, "as-1")
        .unwrap();
    let child_signer = AgentRequestSigner::new(child_key, Some(&child));
    let direct = PersonTokenInput {
        agent_token: &child,
        ..input.clone()
    };
    assert!(prepare_person_token_request(&direct, &child_signer, &keys(&s)).is_err());
    // Parent-mediated: the parent asks with the sub-agent token; the person
    // token is bound to the sub-agent key and limited by its lifetime.
    let mediated = PersonTokenInput {
        subagent_token: Some(&child),
        ..input
    };
    let prepared = prepare_person_token_request(&mediated, &signer, &keys(&s)).unwrap();
    assert_eq!(prepared.params["subagent_token"], child.as_str());
    let child_cnf = SigningKey::from_ed25519_seed(&[13; 32]).public_jwk();
    let mut p = PersonTokenParams::new(
        PERSON_SERVER,
        RESOURCE,
        "user-1",
        &child_cnf,
        NOW + 3600,
        NOW,
    );
    p.jti = Some("pt-z");
    let too_long = create_person_token(&p, &s.person_server, "ps-1").unwrap();
    assert!(
        prepared
            .check_person_token(&obj(json!({"person_token": too_long})), &keys(&s))
            .is_err()
    );
    p.agent_exp = NOW + 600;
    p.jti = Some("pt-w");
    let ok = create_person_token(&p, &s.person_server, "ps-1").unwrap();
    prepared
        .check_person_token(&obj(json!({"person_token": ok})), &keys(&s))
        .unwrap();
}
