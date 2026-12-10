//! Interop fix from christian-posta/aauth-python-library#6: `aud` is read
//! as a string or a one-element array (aauth-go issues arrays) and written
//! as a string.
mod common;

use ais_aauth::{
    ErrorCode, Jwks, SigningKey, TokenBuilder, TokenValidation, decode_unverified, single_audience,
    verify_token,
};
use serde_json::{Value, json};

#[test]
fn aauth_go_tokens_with_aud_arrays_verify_and_normalise() {
    for name in [
        "resource token",
        "auth token",
        "auth token (AS-issued)",
        "person token",
    ] {
        let case = common::case("jwt.json", name);
        assert!(case["claims"]["aud"].is_array(), "{name}");
        let token = common::verify_jwt_vector(&case).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(token.claims["aud"], case["claims"]["aud"][0], "{name}");
    }
}

#[test]
fn single_audience_accepts_string_and_one_element_array() {
    for v in [
        json!("https://resource.example"),
        json!(["https://resource.example"]),
    ] {
        assert_eq!(
            single_audience(Some(&v)).unwrap(),
            "https://resource.example"
        );
    }
}

#[test]
fn single_audience_rejects_other_values() {
    for v in [
        json!([]),
        json!(["https://resource.example", "https://other.example"]),
        json!([["https://resource.example"]]),
        json!(["https://Resource.example"]),
        Value::Null,
        json!(5),
    ] {
        assert_eq!(
            single_audience(Some(&v)).unwrap_err().code(),
            ErrorCode::InvalidJwt,
            "{v}"
        );
    }
    assert!(single_audience(None).is_err());
}

fn person(aud: Value) -> (String, Jwks) {
    let ps = SigningKey::from_ed25519_seed(&[3; 32]);
    let agent = SigningKey::from_ed25519_seed(&[4; 32]);
    let token = TokenBuilder::person("https://ps.example")
        .claim("aud", aud)
        .subject("user-1")
        .jti("pt-1")
        .lifetime(1_800_000_000, 1_800_000_600)
        .confirmation_key(&agent.public_jwk())
        .sign(&ps, "ps-key")
        .unwrap();
    let mut jwk = ps.public_jwk();
    jwk.kid = Some("ps-key".into());
    (token, Jwks::new([jwk]))
}

#[test]
fn builder_writes_aud_as_string() {
    let (token, jwks) = person(json!(["https://resource.example"]));
    assert_eq!(
        decode_unverified(&token).unwrap().claims["aud"],
        json!("https://resource.example")
    );
    let validation = TokenValidation {
        now: Some(1_800_000_001),
        expected_audience: Some("https://resource.example".into()),
        ..TokenValidation::default()
    };
    verify_token(&token, &jwks, &validation).unwrap();
}

#[test]
fn builder_refuses_several_audiences() {
    let ps = SigningKey::from_ed25519_seed(&[3; 32]);
    let err = TokenBuilder::person("https://ps.example")
        .claim("aud", json!(["https://a.example", "https://b.example"]))
        .subject("user-1")
        .jti("pt-1")
        .lifetime(1_800_000_000, 1_800_000_600)
        .confirmation_key(&ps.public_jwk())
        .sign(&ps, "ps-key")
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidJwt);
}

#[test]
fn audience_mismatch_is_rejected() {
    let (token, jwks) = person(json!("https://resource.example"));
    let validation = TokenValidation {
        now: Some(1_800_000_001),
        expected_audience: Some("https://other.example".into()),
        ..TokenValidation::default()
    };
    assert_eq!(
        verify_token(&token, &jwks, &validation).unwrap_err().code(),
        ErrorCode::InvalidJwt
    );
}
