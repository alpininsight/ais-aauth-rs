//! Interop fix from christian-posta/aauth-python-library#4: the Signature
//! member is an RFC 8941 Byte Sequence (standard base64 with padding), not
//! base64url.
mod common;

use ais_aauth::{
    ErrorCode, SignOptions, build_signature_header, parse_signature_header, sign_request,
};

#[test]
fn build_uses_standard_base64_with_padding() {
    // 0xfb 0xff is "+/8=" in standard base64 and "-_8" in base64url.
    assert_eq!(build_signature_header("sig", &[0xfb, 0xff]), "sig=:+/8=:");
    assert_eq!(build_signature_header("sig1", &[0xfb, 0xff]), "sig1=:+/8=:");
}

#[test]
fn round_trip() {
    for raw in [vec![0xfb, 0xff], (0u8..64).collect(), vec![0xff; 64]] {
        let header = build_signature_header("sig", &raw);
        assert_eq!(parse_signature_header(&header, "sig").unwrap(), raw);
    }
}

#[test]
fn parse_rejects_base64url_and_non_byte_sequences() {
    for bad in [
        "sig=:-_8:",
        "sig=:+/8:",
        r#"sig="not bytes""#,
        "sig=token",
        "sig=(:YQ==:)",
    ] {
        let err = parse_signature_header(bad, "sig").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidSignature, "{bad}");
    }
}

#[test]
fn signing_reproduces_the_aauth_go_ed25519_vectors_byte_for_byte() {
    for name in [
        "GET with agent token",
        "POST with body covers content-digest",
    ] {
        let case = common::case("http-signature.json", name);
        let mut request = common::vector_request(&case, false);
        let signature_key = request.header("signature-key").unwrap();
        let key = common::signing_key(&case["signing_key"]);
        let signed = sign_request(
            &mut request,
            &key,
            &signature_key,
            &SignOptions::new(common::created(&case)),
        )
        .unwrap();
        let expected = &case["signed"];
        assert_eq!(
            signed.signature,
            expected["Signature"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            signed.signature_input,
            expected["Signature-Input"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            signed.content_digest.as_deref(),
            expected["Content-Digest"].as_str(),
            "{name}"
        );
    }
}
