//! Interop fix from christian-posta/aauth-python-library#5: ES256 HTTP
//! signatures are the 64-byte r||s form (RFC 9421 Section 3.3.4), not DER.
mod common;

use ais_aauth::{
    Algorithm, ErrorCode, HttpRequest, SignOptions, SigningKey, VerifyOptions,
    build_jwt_signature_key, build_signature_header, parse_signature_header, sign_request,
    verify_request_signature,
};

fn der(sig: &[u8]) -> Vec<u8> {
    fn int(x: &[u8]) -> Vec<u8> {
        let mut v: Vec<u8> = x.iter().copied().skip_while(|b| *b == 0).collect();
        if v.first().is_some_and(|b| b & 0x80 != 0) {
            v.insert(0, 0);
        }
        let mut out = vec![0x02, v.len() as u8];
        out.extend(v);
        out
    }
    let mut inner = int(&sig[..32]);
    inner.extend(int(&sig[32..]));
    let mut out = vec![0x30, inner.len() as u8];
    out.extend(inner);
    out
}

#[test]
fn aauth_go_es256_vector_verifies_and_is_raw_r_s() {
    let case = common::case("http-signature.json", "POST with body, ES256 key");
    assert_eq!(common::run_http_vector(&case), "valid");
    let sig = parse_signature_header(case["signed"]["Signature"].as_str().unwrap(), "sig").unwrap();
    assert_eq!(sig.len(), 64);
}

fn signed_es256() -> (HttpRequest, SigningKey) {
    let key = SigningKey::from_p256_scalar(&[0x11; 32]).unwrap();
    assert_eq!(key.algorithm(), Algorithm::Es256);
    let mut request = HttpRequest::new("POST", "https://ps.example/token")
        .with_header("Content-Type", "application/json")
        .with_body(br#"{"resource_token":"x"}"#.to_vec());
    let sk = build_jwt_signature_key("sig", "a.b.c");
    sign_request(&mut request, &key, &sk, &SignOptions::new(1_800_000_000)).unwrap();
    (request, key)
}

#[test]
fn es256_signing_emits_64_byte_r_s() {
    let (request, key) = signed_es256();
    let sig = parse_signature_header(&request.header("signature").unwrap(), "sig").unwrap();
    assert_eq!(sig.len(), 64);
    verify_request_signature(
        &request,
        &key.verifying_key(),
        &VerifyOptions::at(1_800_000_000),
    )
    .unwrap();
}

#[test]
fn der_encoded_es256_signature_is_rejected() {
    let (mut request, key) = signed_es256();
    let raw = parse_signature_header(&request.header("signature").unwrap(), "sig").unwrap();
    request.set_header("Signature", &build_signature_header("sig", &der(&raw)));
    let err = verify_request_signature(
        &request,
        &key.verifying_key(),
        &VerifyOptions::at(1_800_000_000),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSignature);
}

#[test]
fn aauth_go_es256_jws_vector_verifies() {
    let case = common::case("jwt.json", "agent token (ES256)");
    common::verify_jwt_vector(&case).unwrap();
}
