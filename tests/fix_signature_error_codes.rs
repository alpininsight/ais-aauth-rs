//! Interop fix from christian-posta/aauth-python-library#9: an unusable
//! Signature-Key is `invalid_signature`, not `invalid_jwt`; schemes other
//! than jwt are `unsupported_scheme` (Signature-Key-09 Section 5.1).
mod common;

use ais_aauth::{ErrorCode, HttpRequest, Jwks, Requirements, ResourceVerifier};

fn verify(signature_key: Option<&str>, signature_input: &str) -> ErrorCode {
    let mut request = HttpRequest::new("GET", "https://resource.example/api")
        .with_header("Signature-Input", signature_input)
        .with_header("Signature", "sig=:AAAA:");
    if let Some(sk) = signature_key {
        request.set_header("Signature-Key", sk);
    }
    let verifier = ResourceVerifier::new(Jwks::default(), ["resource.example"]);
    verifier
        .verify(&request, &Requirements::default(), common::NOW)
        .unwrap_err()
        .code()
}

fn input() -> String {
    format!(
        r#"sig=("@method" "@authority" "@path" "signature-key");created={}"#,
        common::NOW
    )
}

#[test]
fn aauth_go_signature_key_error_codes() {
    let mut n = 0;
    for case in common::cases("signature-key.json") {
        let Some(expected) = case["error"].as_str() else {
            continue;
        };
        let header = case["header"].as_str().unwrap();
        assert_eq!(
            verify(Some(header), &input()).as_str(),
            expected,
            "{header}"
        );
        n += 1;
    }
    assert_eq!(n, 6);
}

#[test]
fn missing_signature_key_is_invalid_signature() {
    assert_eq!(verify(None, &input()), ErrorCode::InvalidSignature);
    assert_eq!(verify(Some(""), &input()), ErrorCode::InvalidSignature);
}

#[test]
fn malformed_signature_input_is_invalid_signature() {
    assert_eq!(
        verify(Some(r#"sig=jwt;jwt="a.b.c""#), "not a dictionary("),
        ErrorCode::InvalidSignature
    );
}

#[test]
fn a_usable_member_with_a_broken_token_is_invalid_jwt() {
    // Only once the Signature-Key member is usable do token errors apply.
    assert_eq!(
        verify(Some(r#"sig=jwt;jwt="a.b.c""#), &input()),
        ErrorCode::InvalidJwt
    );
}
