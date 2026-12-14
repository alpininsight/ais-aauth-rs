//! Interop fix from christian-posta/aauth-python-library#7 (aauth-signing
//! 0.3.0): "Exactly one signature label is supported". A `Signature-Input`
//! with more than one dictionary member is rejected as `invalid_signature`,
//! also when a label is passed, wherever it is read.
mod common;

use ais_aauth::{
    ErrorCode, HttpRequest, Jwks, Requirements, ResourceVerifier, RevocationChecker,
    RevocationManager, RevocationRole, RevocationStore, SignOptions, SigningKey, VerifyOptions,
    parse_signature_input, sign_request, sign_revocation_request, verify_request_signature,
};
use serde_json::Map;

const OTHER: &str = r#"other=("@method");created=1800000000"#;

fn signed_request(setup: &common::Setup) -> HttpRequest {
    let token = setup.agent_token();
    let mut request = HttpRequest::new("GET", "https://resource.example/api");
    sign_request(
        &mut request,
        &setup.agent,
        &format!(r#"sig=jwt;jwt="{token}""#),
        &SignOptions::new(common::NOW),
    )
    .unwrap();
    request
}

/// The signed request with an extra `Signature-Input` member, after or
/// before the real one.
fn with_extra_member(request: &HttpRequest, before: bool) -> HttpRequest {
    let input = request.header("signature-input").unwrap();
    let mut changed = request.clone();
    let value = if before {
        format!("{OTHER}, {input}")
    } else {
        format!("{input}, {OTHER}")
    };
    changed.set_header("Signature-Input", &value);
    changed
}

#[test]
fn parse_rejects_a_second_member_after_the_signature() {
    let header = format!(r#"sig=("@method");created=1800000000, {OTHER}"#);
    for label in [None, Some("sig"), Some("other")] {
        let err = parse_signature_input(&header, label).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidSignature, "{label:?}");
    }
}

#[test]
fn parse_rejects_a_second_member_before_the_signature() {
    let header = format!(r#"{OTHER}, sig=("@method");created=1800000000"#);
    for label in [None, Some("sig"), Some("other")] {
        let err = parse_signature_input(&header, label).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidSignature, "{label:?}");
    }
}

#[test]
fn parse_still_accepts_exactly_one_member() {
    let header = r#"sig=("@method");created=1800000000"#;
    assert_eq!(parse_signature_input(header, None).unwrap().label(), "sig");
    assert_eq!(
        parse_signature_input(header, Some("sig")).unwrap().label(),
        "sig"
    );
    // A label that does not name the single member is still an error.
    let err = parse_signature_input(header, Some("other")).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSignature);
}

#[test]
fn low_level_verification_rejects_extra_members() {
    let setup = common::Setup::new(SigningKey::from_ed25519_seed(&[5; 32]));
    let request = signed_request(&setup);
    let key = setup.agent.verifying_key();
    let options = VerifyOptions::at(common::NOW);
    // Control: the unchanged single-member request verifies.
    verify_request_signature(&request, &key, &options).unwrap();

    for before in [false, true] {
        let changed = with_extra_member(&request, before);
        let labelled = VerifyOptions::at(common::NOW).with_label("sig");
        for options in [&options, &labelled] {
            let err = verify_request_signature(&changed, &key, options).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidSignature, "before={before}");
        }
    }
}

#[test]
fn resource_verifier_rejects_extra_members_as_invalid_signature() {
    let setup = common::Setup::new(SigningKey::from_ed25519_seed(&[5; 32]));
    let request = signed_request(&setup);
    let verifier = ResourceVerifier::new(setup.resolver(), ["resource.example"]);
    // Control: the unchanged single-member request verifies.
    verifier
        .verify(&request, &Requirements::default(), common::NOW)
        .unwrap();

    for before in [false, true] {
        let changed = with_extra_member(&request, before);
        let err = verifier
            .verify(&changed, &Requirements::default(), common::NOW)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidSignature, "before={before}");
    }
}

#[test]
fn resource_verifier_rejects_extra_members_without_a_signature_key() {
    let request = HttpRequest::new("GET", "https://resource.example/api")
        .with_header(
            "Signature-Input",
            format!(r#"sig=("@method");created={}, {OTHER}"#, common::NOW),
        )
        .with_header("Signature", "sig=:AAAA:");
    let verifier = ResourceVerifier::new(Jwks::default(), ["resource.example"]);
    let err = verifier
        .verify(&request, &Requirements::default(), common::NOW)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSignature);
}

fn clock() -> i64 {
    common::NOW
}

#[test]
fn revocation_manager_rejects_extra_members_with_401() {
    let server = SigningKey::from_ed25519_seed(&[1; 32]);
    let mut jwk = server.public_jwk();
    jwk.kid = Some("as-1".into());
    let keys = common::resolver(vec![(common::AGENT_SERVER, Jwks::new([jwk]))]);
    let request = sign_revocation_request(
        "https://ps.example/revoke",
        "agent-1",
        common::NOW + 600,
        &server,
        common::AGENT_SERVER,
        "as-1",
        "aauth-agent.json",
        common::NOW,
    )
    .unwrap();
    let new_manager = || {
        RevocationManager::new(
            common::PERSON_SERVER,
            RevocationRole::PersonServer,
            RevocationStore::new().with_clock(clock),
            [common::AGENT_SERVER],
        )
        .unwrap()
    };
    let mut send = |_: &str, _: &str, _: i64| Map::new();

    // Control: the unchanged single-member request is handled.
    let mut manager = new_manager();
    let response = manager.handle_request(&request, &keys, common::NOW, &mut send);
    assert_eq!(response.status, 200);
    assert!(manager.store().is_revoked(common::AGENT_SERVER, "agent-1"));

    for before in [false, true] {
        let mut manager = new_manager();
        let changed = with_extra_member(&request, before);
        let response = manager.handle_request(&changed, &keys, common::NOW, &mut send);
        assert_eq!(response.status, 401, "before={before}");
        assert!(
            response
                .header("signature-error")
                .unwrap()
                .contains("invalid_signature"),
            "before={before}"
        );
        assert!(!manager.store().is_revoked(common::AGENT_SERVER, "agent-1"));
    }
}
