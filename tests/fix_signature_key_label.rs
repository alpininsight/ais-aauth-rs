//! Interop fix from christian-posta/aauth-python-library#7: the
//! Signature-Key member is selected by the label of the signature
//! (Signature-Key-09 Section 3); other members are ignored.
mod common;

use ais_aauth::{
    ErrorCode, HttpRequest, Requirements, ResourceVerifier, SignOptions, SigningKey, VerifyOptions,
    parse_signature_key, sign_request, verify_request_signature,
};

#[test]
fn aauth_go_signature_key_vectors_parse_by_label() {
    let mut n = 0;
    for case in common::cases("signature-key.json") {
        let header = case["header"].as_str().unwrap();
        let Some(scheme) = case["scheme"].as_str() else {
            continue;
        };
        let member = parse_signature_key(header, "sig").unwrap_or_else(|e| panic!("{header}: {e}"));
        assert_eq!(member.scheme, scheme, "{header}");
        for (k, v) in case["params"].as_object().unwrap() {
            assert_eq!(member.param_str(k), v.as_str(), "{header} param {k}");
        }
        n += 1;
    }
    assert_eq!(n, 7);
}

#[test]
fn member_for_another_label_is_not_used() {
    let header = r#"sig1=hwk;kty="OKP", sig=jwt;jwt="a.b.c";cache"#;
    assert_eq!(parse_signature_key(header, "sig").unwrap().scheme, "jwt");
    assert_eq!(parse_signature_key(header, "sig1").unwrap().scheme, "hwk");
    let err = parse_signature_key(r#"sig1=jwt;jwt="a.b.c""#, "sig").unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSignature);
}

#[test]
fn verifier_uses_the_signature_input_label() {
    let key = SigningKey::from_ed25519_seed(&[9; 32]);
    let mut request = HttpRequest::new("GET", "https://resource.example/api");
    let two_members = r#"other=hwk;kty="OKP";crv="Ed25519";x="AAAA", agent=jwt;jwt="a.b.c""#;
    sign_request(
        &mut request,
        &key,
        two_members,
        &SignOptions::new(common::NOW).with_label("agent"),
    )
    .unwrap();
    assert!(
        request
            .header("signature-input")
            .unwrap()
            .starts_with("agent=(")
    );
    let verified = verify_request_signature(
        &request,
        &key.verifying_key(),
        &VerifyOptions::at(common::NOW),
    )
    .unwrap();
    assert_eq!(verified.label(), "agent");

    // A Signature-Key without a member for the label does not verify.
    let mut other = request.clone();
    other.set_header("Signature-Key", r#"other=jwt;jwt="a.b.c""#);
    let err = verify_request_signature(
        &other,
        &key.verifying_key(),
        &VerifyOptions::at(common::NOW),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSignature);
}

#[test]
fn resource_verifier_picks_the_agent_member_among_several() {
    let setup = common::Setup::new(SigningKey::from_ed25519_seed(&[5; 32]));
    let token = setup.agent_token();
    let mut request = HttpRequest::new("GET", "https://resource.example/api");
    let header = format!(r#"sig1=hwk;kty="OKP";crv="Ed25519";x="AAAA", sig=jwt;jwt="{token}""#);
    sign_request(
        &mut request,
        &setup.agent,
        &header,
        &SignOptions::new(common::NOW),
    )
    .unwrap();
    let verifier = ResourceVerifier::new(setup.resolver(), ["resource.example"]);
    let verified = verifier
        .verify(&request, &Requirements::default(), common::NOW)
        .unwrap();
    assert_eq!(verified.agent_id(), Some("aauth:assistant@agent.example"));
}
