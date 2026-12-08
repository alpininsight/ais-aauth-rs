//! All aauth-go jwt vectors: valid tokens verify, rejected ones fail.
mod common;

#[test]
fn aauth_go_valid_tokens_verify() {
    let mut n = 0;
    for case in common::cases("jwt.json")
        .iter()
        .filter(|c| c.get("reject").is_none())
    {
        let token =
            common::verify_jwt_vector(case).unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
        assert_eq!(
            token.jti(),
            case["claims"]["jti"].as_str(),
            "{}",
            case["name"]
        );
        n += 1;
    }
    assert_eq!(n, 7);
}

#[test]
fn aauth_go_rejected_tokens_fail() {
    let mut n = 0;
    for case in common::cases("jwt.json")
        .iter()
        .filter(|c| c.get("reject").is_some())
    {
        assert!(
            common::verify_jwt_vector(case).is_err(),
            "{} must be rejected",
            case["name"]
        );
        n += 1;
    }
    assert_eq!(n, 7);
}

#[test]
fn rejected_tokens_report_the_expected_codes() {
    use ais_aauth::ErrorCode::*;
    for (name, code) in [
        ("JWS alg EdDSA is rejected", UnsupportedAlgorithm),
        ("JWS alg none is rejected", UnsupportedAlgorithm),
        ("cnf.jwk without alg is rejected", UnsupportedAlgorithm),
        ("cnf.jwk crv disagreeing with alg is rejected", InvalidKey),
        ("iat absent is rejected", InvalidJwt),
        ("iss not a server identifier is rejected", InvalidJwt),
        ("person token carrying scope is rejected", InvalidJwt),
    ] {
        let err = common::verify_jwt_vector(&common::case("jwt.json", name)).unwrap_err();
        assert_eq!(err.code(), code, "{name}: {err}");
    }
}

#[test]
fn vector_kid_is_the_rfc7638_thumbprint() {
    let case = common::case("jwt.json", "agent token");
    let jwk = common::public_jwk(&case["signing_key"]);
    assert_eq!(jwk.thumbprint().unwrap(), case["kid"].as_str().unwrap());
    let case = common::case("jwt.json", "agent token (ES256)");
    let jwk = common::public_jwk(&case["signing_key"]);
    assert_eq!(jwk.thumbprint().unwrap(), case["kid"].as_str().unwrap());
}
