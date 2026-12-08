//! All aauth-go http-signature vectors (RFC 9421 under the AAuth profile).
mod common;

#[test]
fn aauth_go_http_signature_vectors() {
    let cases = common::cases("http-signature.json");
    assert_eq!(cases.len(), 13);
    for case in &cases {
        assert_eq!(
            common::run_http_vector(case),
            case["expect"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}
