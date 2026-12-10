//! AAuth headers. Cases ported from the JS reference
//! (@aauth/protocol requirement.test.ts, capabilities.test.ts,
//! access-mode.test.ts, @aauth/interaction-code index.test.ts,
//! @aauth/resource challenge.test.ts) and the Python reference
//! (headers/aauth_header.py, tests/test_draft11_governance.py token68).

use ais_aauth::{
    AAuthChallenge, AcceptSignature, AccessMode, AccessModePlan, Capability, Challenge, Error,
    ErrorBody, ErrorCode, HttpResponse, Requirement, SIGKEY_JKT, SIGKEY_URI, SignatureErrorHeader,
    accept_signature_response, build_aauth_access_header, build_accept_signature,
    build_authorization_aauth, build_capabilities_header, canonicalize_interaction_code,
    error_response, extract_resource_token, parse_accept_signature, parse_authorization_aauth,
    parse_capabilities_header, parse_challenge, parse_requirement_header, parse_signature_error,
    plan_access_mode, requirement_response,
};

fn code(header: &str) -> ErrorCode {
    parse_requirement_header(header).unwrap_err().code()
}

#[test]
fn requirement_values_without_parameters() {
    for r in [
        Requirement::AgentToken,
        Requirement::PersonToken,
        Requirement::Approval,
        Requirement::Clarification,
        Requirement::Claims,
    ] {
        let header = format!("requirement={}", r.as_str());
        assert_eq!(
            parse_requirement_header(&header).unwrap(),
            AAuthChallenge::new(r)
        );
        assert_eq!(AAuthChallenge::new(r).to_header().unwrap(), header);
    }
}

#[test]
fn requirement_parameters() {
    let c = parse_requirement_header(
        r#"requirement=auth-token; resource-token="eyJhbGci.eyJzdWIi.sig""#,
    )
    .unwrap();
    assert_eq!(c, AAuthChallenge::auth_token("eyJhbGci.eyJzdWIi.sig"));
    let c = parse_requirement_header(
        r#"requirement=interaction; url="https://example.com/interact"; code="A1B2-C3D4""#,
    )
    .unwrap();
    assert_eq!(c.url.as_deref(), Some("https://example.com/interact"));
    assert_eq!(c.code.as_deref(), Some("A1B2-C3D4"));
    // Folded header, as printed in the spec.
    let folded = "requirement=interaction;\r\n    url=\"https://example.com/interact\";\r\n    code=\"A1B2-C3D4\"";
    assert_eq!(
        parse_requirement_header(folded).unwrap().code.as_deref(),
        Some("A1B2-C3D4")
    );
    // Unknown parameters and members are ignored; ';' inside strings is kept.
    assert_eq!(
        parse_requirement_header(r#"requirement=approval; retry-hint="soon"; nonce=7"#).unwrap(),
        AAuthChallenge::new(Requirement::Approval)
    );
    assert_eq!(
        parse_requirement_header(
            r#"requirement=interaction; url="https://example.com/a;b"; code="XYZ""#
        )
        .unwrap()
        .url
        .as_deref(),
        Some("https://example.com/a;b")
    );
    assert_eq!(
        parse_requirement_header("other=1, requirement=approval").unwrap(),
        AAuthChallenge::new(Requirement::Approval)
    );
    // Bare token resource-token, duplicate members (last wins), code only.
    assert_eq!(
        parse_requirement_header("requirement=auth-token; resource-token=eyJhbGci.eyJzdWIi.sig")
            .unwrap()
            .resource_token
            .as_deref(),
        Some("eyJhbGci.eyJzdWIi.sig")
    );
    assert_eq!(
        parse_requirement_header("requirement=approval, requirement=claims")
            .unwrap()
            .requirement,
        Requirement::Claims
    );
    assert_eq!(
        parse_requirement_header(r#"requirement=interaction; code="A1B2-C3D4""#).unwrap(),
        AAuthChallenge::interaction("A1B2-C3D4", None)
    );
}

#[test]
fn requirement_errors() {
    for v in [
        "requirement=payment",
        "requirement=aauth-access-token",
        "requirement=Approval",
    ] {
        assert_eq!(code(v), ErrorCode::UnsupportedRequirement, "{v}");
    }
    for v in [
        "",
        "   ",
        r#"resource-token="eyJ...""#,
        r#"requirement="""#,
        "requirement=",
        "requirement=approval, ,",
        r#"requirement="unterminated"#,
        r#"requirement=interaction; code="a\b""#,
        "requirement=auth-token",
        r#"requirement=auth-token; url="https://x.example""#,
        "requirement=interaction",
        r#"requirement=interaction; url="https://x.example""#,
    ] {
        assert_eq!(code(v), ErrorCode::InvalidRequest, "{v}");
    }
}

#[test]
fn requirement_build_and_round_trip() {
    assert_eq!(
        AAuthChallenge::auth_token("eyJ.a.b").to_header().unwrap(),
        r#"requirement=auth-token;resource-token="eyJ.a.b""#
    );
    assert_eq!(
        AAuthChallenge::interaction("A1B2-C3D4", Some("https://example.com/interact"))
            .to_header()
            .unwrap(),
        r#"requirement=interaction;url="https://example.com/interact";code="A1B2-C3D4""#
    );
    assert_eq!(
        AAuthChallenge::new(Requirement::AuthToken)
            .to_header()
            .unwrap_err()
            .code(),
        ErrorCode::InvalidRequest
    );
    let tricky = AAuthChallenge::interaction(r#"A"B\C"#, Some("https://example.com/a;b"));
    assert_eq!(
        parse_requirement_header(&tricky.to_header().unwrap()).unwrap(),
        tricky
    );
    assert_eq!(Requirement::ALL.len(), 7);
    assert_eq!(Requirement::from_wire("pseudonym"), None);
    assert_eq!(Requirement::AuthToken.status(), 401);
    assert_eq!(Requirement::Interaction.status(), 202);
}

#[test]
fn accept_signature_build_and_parse() {
    let members = [
        AcceptSignature::new("sig", &["@method", "@authority", "@path"], SIGKEY_URI)
            .with_alg("ecdsa-p256-sha256"),
    ];
    let header = build_accept_signature(&members).unwrap();
    assert_eq!(
        header,
        r#"sig=("@method" "@authority" "@path");alg="ecdsa-p256-sha256";sigkey=uri"#
    );
    assert_eq!(parse_accept_signature(&header).unwrap(), members);
    let parsed =
        parse_accept_signature(r#"sig=("@method" "@authority" "@path");sigkey=jkt"#).unwrap();
    assert_eq!(parsed[0].sigkey.as_deref(), Some(SIGKEY_JKT));
    assert!(parse_accept_signature("sig=jwt").is_err());
}

#[test]
fn signature_error_build_and_parse() {
    let h = SignatureErrorHeader::new(ErrorCode::InvalidInput).with_required_input(&[
        "@method",
        "@authority",
        "@path",
        "signature-key",
    ]);
    let value = h.to_header().unwrap();
    assert_eq!(
        value,
        r#"error=invalid_input, required_input=("@method" "@authority" "@path" "signature-key")"#
    );
    assert_eq!(parse_signature_error(&value).unwrap(), h);
    let h = SignatureErrorHeader::new(ErrorCode::UnsupportedAlgorithm)
        .with_supported_algorithms(&["ed25519"]);
    assert_eq!(
        h.to_header().unwrap(),
        r#"error=unsupported_algorithm, supported_algorithms=("ed25519")"#
    );
    // Details are only written for their own error code.
    let h = SignatureErrorHeader::new(ErrorCode::InvalidSignature).with_required_input(&["@path"]);
    assert_eq!(h.to_header().unwrap(), "error=invalid_signature");
    assert!(
        SignatureErrorHeader::from_error(&Error::new(ErrorCode::InsufficientScope, "x")).is_none()
    );
}

#[test]
fn capabilities_header() {
    assert_eq!(
        build_capabilities_header(&["interaction", " clarification ", "", "payment"]).unwrap(),
        "interaction, clarification, payment"
    );
    assert!(build_capabilities_header(&["not a token"]).is_err());
    assert_eq!(
        parse_capabilities_header("interaction, future-thing, payment"),
        vec![Capability::Interaction, Capability::Payment]
    );
    assert_eq!(parse_capabilities_header("interaction,,"), vec![]);
    assert_eq!(
        parse_capabilities_header(r#"("interaction"), clarification"#),
        vec![Capability::Clarification]
    );
}

#[test]
fn access_mode_planning() {
    assert_eq!(plan_access_mode(None, false), AccessModePlan::Undeclared);
    assert_eq!(
        plan_access_mode(Some("bogus"), true),
        AccessModePlan::Undeclared
    );
    assert_eq!(
        plan_access_mode(Some(" agent-token "), false),
        AccessModePlan::Satisfiable(AccessMode::AgentToken)
    );
    assert_eq!(
        plan_access_mode(Some("session-token"), false),
        AccessModePlan::Satisfiable(AccessMode::SessionToken)
    );
    for m in ["person-token", "auth-token", "per-call"] {
        assert!(matches!(
            plan_access_mode(Some(m), false),
            AccessModePlan::Unsatisfiable(..)
        ));
        assert!(matches!(
            plan_access_mode(Some(m), true),
            AccessModePlan::Satisfiable(..)
        ));
    }
}

#[test]
fn session_tokens_are_token68() {
    assert_eq!(
        build_aauth_access_header("abc.DEF-_~+/==").unwrap(),
        "abc.DEF-_~+/=="
    );
    for bad in ["", "a b", "a\tb", "a,b", "==", "tok\u{e9}n"] {
        assert!(build_aauth_access_header(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        build_authorization_aauth("s3ss10n").unwrap(),
        "AAuth s3ss10n"
    );
    assert_eq!(
        parse_authorization_aauth("aauth s3ss10n")
            .unwrap()
            .as_deref(),
        Some("s3ss10n")
    );
    assert_eq!(parse_authorization_aauth("Bearer x").unwrap(), None);
    assert_eq!(parse_authorization_aauth("").unwrap(), None);
    assert!(parse_authorization_aauth("AAuth").is_err());
    assert!(parse_authorization_aauth("AAuth a b").is_err());
}

#[test]
fn interaction_codes() {
    assert_eq!(
        ais_aauth::atoms::interaction_code::code_from_bytes([0; 5]),
        "0000-0000"
    );
    assert_eq!(
        ais_aauth::atoms::interaction_code::code_from_bytes([0xff; 5]),
        "ZZZZ-ZZZZ"
    );
    assert_eq!(canonicalize_interaction_code("abcd-efgh"), "ABCD-EFGH");
    assert_eq!(canonicalize_interaction_code("il0o-1234"), "1100-1234");
    assert_eq!(canonicalize_interaction_code("ABCDEFGH"), "ABCD-EFGH");
    #[cfg(feature = "getrandom")]
    {
        let code = ais_aauth::generate_interaction_code().unwrap();
        assert_eq!(code.len(), 9);
        assert_eq!(canonicalize_interaction_code(&code), code);
        assert!(
            code.bytes()
                .all(|c| c == b'-' || ais_aauth::atoms::interaction_code::CROCKFORD32.contains(&c))
        );
    }
}

#[test]
fn challenges_in_responses() {
    let r = requirement_response(&AAuthChallenge::auth_token("eyJ.rt.sig")).unwrap();
    assert_eq!(r.status, 401);
    assert_eq!(extract_resource_token(&r).as_deref(), Some("eyJ.rt.sig"));
    let r = requirement_response(&AAuthChallenge::interaction("ABCD-EFGH", None)).unwrap();
    assert_eq!(r.status, 202);
    assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));

    // AAuth-Requirement wins over Accept-Signature.
    let both = HttpResponse::new(401)
        .with_header("Accept-Signature", r#"sig=("@method");sigkey=uri"#)
        .with_header("aauth-requirement", "requirement=agent-token");
    assert_eq!(
        parse_challenge(&both).unwrap(),
        Some(Challenge::Requirement(AAuthChallenge::new(
            Requirement::AgentToken
        )))
    );
    let accept =
        accept_signature_response(&[AcceptSignature::new("sig", &["@method"], SIGKEY_JKT)])
            .unwrap();
    assert!(matches!(
        parse_challenge(&accept).unwrap(),
        Some(Challenge::AcceptSignature(_))
    ));
    assert_eq!(parse_challenge(&HttpResponse::new(200)).unwrap(), None);
    // Legacy headers are not read.
    let legacy =
        HttpResponse::new(401).with_header("Signature-Requirement", "requirement=pseudonym");
    assert_eq!(parse_challenge(&legacy).unwrap(), None);
}

#[test]
fn error_responses() {
    let r = error_response(
        &Error::new(ErrorCode::InvalidInput, "missing"),
        Some(&["@method", "signature-key"]),
    );
    assert_eq!(r.status, 401);
    assert_eq!(
        r.header("signature-error").as_deref(),
        Some(r#"error=invalid_input, required_input=("@method" "signature-key")"#)
    );
    assert_eq!(r.json_object()["error"], "invalid_input");
    assert!(r.json_object().get("detail").is_none());
    let r = error_response(&Error::new(ErrorCode::InsufficientScope, "x"), None);
    assert_eq!(r.status, 403);
    assert!(r.header("signature-error").is_none());
    let r = error_response(&Error::new(ErrorCode::InvalidRequest, "x"), None);
    assert_eq!(r.status, 400);
    let body =
        ErrorBody::from_value(&serde_json::json!({"error": "denied", "error_description": "no"}))
            .unwrap();
    assert_eq!(body.code(), Some(ErrorCode::Denied));
    assert_eq!(body.detail.as_deref(), Some("no"));
    assert_eq!(ErrorCode::from_wire("slow_down"), Some(ErrorCode::SlowDown));
    for c in ErrorCode::ALL {
        assert_eq!(ErrorCode::from_wire(c.as_str()), Some(*c));
    }
}
