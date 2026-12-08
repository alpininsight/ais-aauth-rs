//! Interop fix from christian-posta/aauth-python-library#8: a person token
//! MUST NOT contain scope or account (draft-11 Section 7.1.2).
mod common;

use ais_aauth::{
    ErrorCode, Jwks, Requirements, ResourceVerifier, SigningKey, TokenBuilder, TokenType,
    TokenValidation, sign_jwt, verify_token,
};
use serde_json::{Map, Value, json};

#[test]
fn aauth_go_person_token_with_scope_is_rejected() {
    let case = common::case("jwt.json", "person token carrying scope is rejected");
    let err = common::verify_jwt_vector(&case).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidJwt);
    assert!(err.message().contains("scope or account"), "{err}");
}

#[test]
fn aauth_go_person_token_without_scope_still_verifies() {
    let case = common::case("jwt.json", "person token");
    let token = common::verify_jwt_vector(&case).unwrap();
    assert_eq!(token.token_type, TokenType::Person);
    assert!(!token.claims.contains_key("scope") && !token.claims.contains_key("account"));
}

fn raw_token(typ: &str, dwk: &str, extra: Value) -> (String, Jwks) {
    let issuer = SigningKey::from_ed25519_seed(&[6; 32]);
    let holder = SigningKey::from_ed25519_seed(&[7; 32]);
    let mut claims: Map<String, Value> = serde_json::from_value(json!({
        "iss": "https://ps.example",
        "ps": "https://ps.example",
        "dwk": dwk,
        "aud": "https://resource.example",
        "sub": "user-1",
        "jti": "j1",
        "iat": common::NOW,
        "exp": common::NOW + 600,
        "cnf": {"jwk": holder.public_jwk().to_value()},
    }))
    .unwrap();
    for (k, v) in extra.as_object().unwrap() {
        claims.insert(k.clone(), v.clone());
    }
    let token = sign_jwt(&claims, &issuer, "k1", typ).unwrap();
    let mut jwk = issuer.public_jwk();
    jwk.kid = Some("k1".into());
    (token, Jwks::new([jwk]))
}

fn at_now() -> TokenValidation {
    TokenValidation {
        now: Some(common::NOW + 1),
        ..TokenValidation::default()
    }
}

#[test]
fn person_token_with_scope_or_account_is_rejected() {
    for extra in [
        json!({"scope": "data.read"}),
        json!({"account": "alice@example.com"}),
        json!({"scope": ""}),
    ] {
        let (token, jwks) = raw_token("aa-person+jwt", "aauth-person.json", extra.clone());
        let err = verify_token(&token, &jwks, &at_now()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidJwt, "{extra}");
        assert!(err.message().contains("scope or account"), "{err}");
    }
}

#[test]
fn auth_token_may_carry_scope_and_account() {
    let (token, jwks) = raw_token(
        "aa-auth+jwt",
        "aauth-person.json",
        json!({"scope": "data.read", "account": "alice@example.com"}),
    );
    let token = verify_token(&token, &jwks, &at_now()).unwrap();
    assert_eq!(token.scopes(), vec!["data.read"]);
}

#[test]
fn builder_refuses_scope_on_person_tokens() {
    let key = SigningKey::from_ed25519_seed(&[6; 32]);
    let err = TokenBuilder::person("https://ps.example")
        .subject("user-1")
        .audience("https://resource.example")
        .jti("pt")
        .lifetime(common::NOW, common::NOW + 60)
        .claim("scope", "data.read".into())
        .confirmation_key(&key.public_jwk())
        .sign(&key, "k1")
        .unwrap_err();
    assert!(err.message().contains("scope or account"));
}

#[test]
fn resource_verifier_rejects_person_token_with_scope() {
    let setup = common::Setup::new(SigningKey::from_ed25519_seed(&[8; 32]));
    let verifier = ResourceVerifier::new(setup.resolver(), ["resource.example"])
        .trust_person_server(common::PERSON_SERVER);
    // A person token minted by hand (the builder refuses scope).
    let mut claims: Map<String, Value> = serde_json::from_value(json!({
        "iss": common::PERSON_SERVER, "dwk": "aauth-person.json",
        "aud": "https://resource.example", "sub": "user-1", "jti": "pt-x",
        "iat": common::NOW - 10, "exp": common::NOW + 600, "scope": "data.read",
    }))
    .unwrap();
    let mut cnf = Map::new();
    cnf.insert("jwk".into(), setup.agent.public_jwk().to_value());
    claims.insert("cnf".into(), Value::Object(cnf));
    let token = sign_jwt(&claims, &setup.person_server, "ps-1", "aa-person+jwt").unwrap();
    let err = verifier
        .verify(
            &setup.request(&token),
            &Requirements::default(),
            common::NOW,
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidJwt);
    // Without scope the same flow verifies.
    let ok = setup.person_token(&[]);
    let verified = verifier
        .verify(&setup.request(&ok), &Requirements::default(), common::NOW)
        .unwrap();
    assert_eq!(verified.user_sub(), Some("user-1"));
}
