//! End-to-end: an agent signs, a resource verifies (Ed25519 and ES256 agents).
mod common;

use ais_aauth::{ErrorCode, Requirements, ResourceVerifier, SigningKey};
use common::{NOW, PERSON_SERVER, Setup};

fn agents() -> Vec<SigningKey> {
    vec![
        SigningKey::from_ed25519_seed(&[21; 32]),
        SigningKey::from_p256_scalar(&[22; 32]).unwrap(),
    ]
}

#[test]
fn agent_token_request_verifies() {
    for agent in agents() {
        let setup = Setup::new(agent);
        let verifier = ResourceVerifier::new(setup.resolver(), ["resource.example"]);
        let request = setup.request(&setup.agent_token());
        let verified = verifier
            .verify(
                &request,
                &Requirements {
                    agent_token: true,
                    ..Default::default()
                },
                NOW,
            )
            .unwrap();
        assert_eq!(verified.agent_id(), Some("aauth:assistant@agent.example"));
        assert_eq!(verified.signature.label(), "sig");
    }
}

#[test]
fn tampering_is_detected() {
    let setup = Setup::new(agents().remove(1));
    let verifier = ResourceVerifier::new(setup.resolver(), ["resource.example"]);
    let mut request = setup.request(&setup.agent_token());
    request.body = Some(br#"{"q":2}"#.to_vec());
    let err = verifier
        .verify(&request, &Requirements::default(), NOW)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSignature);

    let mut request = setup.request(&setup.agent_token());
    request.target_uri = "https://resource.example/api/admin?x=1".into();
    let err = verifier
        .verify(&request, &Requirements::default(), NOW)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSignature);
}

#[test]
fn request_signed_by_another_key_than_cnf_is_rejected() {
    let setup = Setup::new(agents().remove(0));
    let token = setup.agent_token();
    let intruder = Setup::new(SigningKey::from_ed25519_seed(&[99; 32]));
    let verifier = ResourceVerifier::new(setup.resolver(), ["resource.example"]);
    let err = verifier
        .verify(&intruder.request(&token), &Requirements::default(), NOW)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSignature);
}

#[test]
fn time_and_authority_checks() {
    let setup = Setup::new(agents().remove(0));
    let verifier = ResourceVerifier::new(setup.resolver(), ["resource.example"]);
    let request = setup.request(&setup.agent_token());
    let late = verifier
        .verify(&request, &Requirements::default(), NOW + 61)
        .unwrap_err();
    assert_eq!(late.code(), ErrorCode::InvalidSignature);
    let early = verifier
        .verify(&request, &Requirements::default(), NOW - 61)
        .unwrap_err();
    assert_eq!(early.code(), ErrorCode::ClockSkew);
    let expired = verifier
        .verify(&request, &Requirements::default(), NOW + 3600)
        .unwrap_err();
    assert_eq!(expired.code(), ErrorCode::ExpiredJwt);
    let other = ResourceVerifier::new(setup.resolver(), ["other.example"]);
    let err = other
        .verify(&request, &Requirements::default(), NOW)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidRequest);
}

#[test]
fn auth_token_scopes_and_trust() {
    let setup = Setup::new(agents().remove(1));
    let request = setup.request(&setup.auth_token("data.read data.write"));
    let untrusted = ResourceVerifier::new(setup.resolver(), ["resource.example"]);
    let err = untrusted
        .verify(&request, &Requirements::default(), NOW)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidJwt);

    let verifier = ResourceVerifier::new(setup.resolver(), ["resource.example"])
        .trust_auth_server(PERSON_SERVER);
    let need = |scopes: &[&str]| Requirements {
        auth_token: true,
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        ..Default::default()
    };
    let ok = verifier
        .verify(&request, &need(&["data.read"]), NOW)
        .unwrap();
    assert_eq!(ok.user_sub(), Some("user-1"));
    assert_eq!(ok.person_server(), Some(PERSON_SERVER));
    let err = verifier
        .verify(&request, &need(&["admin"]), NOW)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InsufficientScope);
    let err = verifier
        .verify(
            &request,
            &Requirements {
                person_token: true,
                ..Default::default()
            },
            NOW,
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidRequest);
}

#[test]
fn person_token_for_another_resource_is_rejected() {
    let setup = Setup::new(agents().remove(0));
    let token = setup.person_token(&[("aud", "https://other.example".into())]);
    let verifier = ResourceVerifier::new(setup.resolver(), ["resource.example"])
        .trust_person_server(PERSON_SERVER);
    let err = verifier
        .verify(&setup.request(&token), &Requirements::default(), NOW)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidJwt);
}
