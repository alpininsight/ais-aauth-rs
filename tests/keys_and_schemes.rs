//! ES384, key generation, JWKS and the Signature-Key schemes `hwk`,
//! `jwks_uri`, `jwt`, `jkt-jwt` and `x509`.
//!
//! Ported from the Python reference (tests/test_draft11.py:
//! key algorithms interoperate, jkt-jwt delegation, keyid conflict, JWKS
//! with unrelated keys) and from the aauth-go signature-key vectors.
mod common;

use ais_aauth::{
    AcceptedSchemes, Algorithm, ErrorCode, HttpRequest, Jwk, Jwks, Requirements, ResourceVerifier,
    SignOptions, SignatureKeyScheme, SigningKey, VerifyOptions, VerifyingKey,
    build_hwk_signature_key, build_jkt_jwt, build_jkt_jwt_signature_key,
    build_jwks_uri_signature_key, build_jwt_signature_key, build_x509_signature_key,
    parse_signature_key, sign_request, verify_signed_request,
};
use common::{NOW, Setup};
use serde_json::{Value, json};

fn no_keys(_: &str, _: &str, _: Option<&str>) -> Option<Jwks> {
    None
}

fn request(key: &SigningKey, signature_key: &str, keyid: Option<&str>) -> HttpRequest {
    let mut request = HttpRequest::new("GET", "https://resource.example/data");
    let mut options = SignOptions::new(NOW);
    options.keyid = keyid.map(String::from);
    sign_request(&mut request, key, signature_key, &options).unwrap();
    request
}

#[test]
fn es384_signs_and_verifies_with_96_byte_signatures() {
    let key = SigningKey::from_p384_scalar(&[5u8; 48]).unwrap();
    assert_eq!(key.algorithm(), Algorithm::Es384);
    let signature = key.sign(b"message");
    assert_eq!(signature.len(), 96);
    let public = VerifyingKey::from_jwk(&key.public_jwk()).unwrap();
    public.verify(b"message", &signature).unwrap();
    assert_eq!(
        public.verify(b"other", &signature).unwrap_err().code(),
        ErrorCode::InvalidSignature
    );
    assert!(public.verify(b"message", &signature[..95]).is_err());
    let jwk = key.public_jwk();
    assert_eq!(jwk.crv.as_deref(), Some("P-384"));
    assert_eq!(jwk.alg.as_deref(), Some("ES384"));
    assert_eq!(
        Algorithm::from_http_signature_name("ecdsa-p384-sha384"),
        Some(Algorithm::Es384)
    );
}

#[test]
fn es384_jwk_must_match_curve() {
    let mut jwk = SigningKey::from_p384_scalar(&[5u8; 48])
        .unwrap()
        .public_jwk();
    jwk.alg = Some("ES256".into());
    assert_eq!(
        VerifyingKey::from_jwk(&jwk).unwrap_err().code(),
        ErrorCode::InvalidKey
    );
}

#[cfg(feature = "getrandom")]
#[test]
fn generated_keys_round_trip_through_private_jwk() {
    for alg in Algorithm::ALL {
        let key = SigningKey::generate(alg).unwrap();
        assert_eq!(key.algorithm(), alg);
        let private = key.to_private_jwk();
        assert!(private.d.is_some());
        assert!(!format!("{private:?}").contains(private.d.as_deref().unwrap()));
        let again = SigningKey::from_jwk(&private).unwrap();
        assert_eq!(again.public_jwk(), key.public_jwk());
        let other = SigningKey::generate(alg).unwrap();
        assert_ne!(other.public_jwk(), key.public_jwk());
    }
}

#[test]
fn jwks_document_skips_private_members_and_unrelated_keys() {
    let key = SigningKey::from_ed25519_seed(&[3; 32]);
    let jwks = Jwks::new([key.to_private_jwk()]);
    let doc = jwks.to_value();
    assert!(doc["keys"][0].get("d").is_none());
    let kid = key.public_jwk().kid.unwrap();
    let mut mixed = Jwks::from_value(&doc).unwrap();
    mixed.keys.insert(
        0,
        json!({"kid": "future", "kty": "AKP", "alg": "ML-DSA-65"}),
    );
    assert_eq!(mixed.select(&kid).unwrap(), key.public_jwk());
}

#[test]
fn key_algorithms_interoperate_in_jwt_and_http_signatures() {
    let agents = [
        SigningKey::from_ed25519_seed(&[31; 32]),
        SigningKey::from_p256_scalar(&[32; 32]).unwrap(),
        SigningKey::from_p384_scalar(&[33; 48]).unwrap(),
    ];
    for agent in agents {
        let setup = Setup::new(agent);
        let verifier = ResourceVerifier::new(setup.resolver(), ["resource.example"])
            .trust_auth_server(common::PERSON_SERVER);
        let request = setup.request(&setup.auth_token("read"));
        let reqs = Requirements {
            auth_token: true,
            ..Default::default()
        };
        verifier.verify(&request, &reqs, NOW).unwrap();
    }
}

#[test]
fn hwk_round_trip_and_keyid_check() {
    let key = SigningKey::from_p384_scalar(&[7u8; 48]).unwrap();
    let header = build_hwk_signature_key("sig", &key.verifying_key());
    let member = parse_signature_key(&header, "sig").unwrap();
    let SignatureKeyScheme::Hwk { jwk } = member.parse_scheme().unwrap() else {
        panic!("hwk expected");
    };
    assert_eq!(
        jwk.thumbprint().unwrap(),
        key.public_jwk().thumbprint().unwrap()
    );

    let thumbprint = key.public_jwk().thumbprint().unwrap();
    let req = request(&key, &header, Some(&thumbprint));
    let (verified, resolved) = verify_signed_request(
        &req,
        &no_keys,
        &AcceptedSchemes::all(),
        &VerifyOptions::at(NOW),
    )
    .unwrap();
    assert_eq!(verified.label(), "sig");
    assert_eq!(resolved.key, key.verifying_key());

    let req = request(&key, &header, Some("other-key"));
    let err = verify_signed_request(
        &req,
        &no_keys,
        &AcceptedSchemes::all(),
        &VerifyOptions::at(NOW),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidKey);
}

#[test]
fn hwk_key_must_be_the_signer() {
    let key = SigningKey::from_ed25519_seed(&[8; 32]);
    let other = SigningKey::from_ed25519_seed(&[9; 32]);
    let header = build_hwk_signature_key("sig", &other.verifying_key());
    let req = request(&key, &header, None);
    let err = verify_signed_request(
        &req,
        &no_keys,
        &AcceptedSchemes::all(),
        &VerifyOptions::at(NOW),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSignature);
}

#[test]
fn aauth_agent_profile_rejects_other_schemes() {
    let key = SigningKey::from_ed25519_seed(&[8; 32]);
    let header = build_hwk_signature_key("sig", &key.verifying_key());
    let req = request(&key, &header, None);
    let err = verify_signed_request(
        &req,
        &no_keys,
        &AcceptedSchemes::aauth_agent(),
        &VerifyOptions::at(NOW),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::UnsupportedScheme);
}

#[test]
fn jwks_uri_uses_the_resolver_and_kid() {
    let server = SigningKey::from_p256_scalar(&[11; 32]).unwrap();
    let mut jwk = server.public_jwk();
    jwk.kid = Some("key-1".into());
    let jwks = Jwks::new([jwk]);
    let resolver = move |id: &str, dwk: &str, kid: Option<&str>| {
        assert_eq!(
            (id, dwk, kid),
            ("https://ps.example", "aauth-person.json", Some("key-1"))
        );
        Some(jwks.clone())
    };
    let header =
        build_jwks_uri_signature_key("sig", "https://ps.example", "aauth-person.json", "key-1");
    let req = request(&server, &header, Some("key-1"));
    let (_, resolved) = verify_signed_request(
        &req,
        &resolver,
        &AcceptedSchemes::all(),
        &VerifyOptions::at(NOW),
    )
    .unwrap();
    assert_eq!(
        resolved.scheme,
        SignatureKeyScheme::JwksUri {
            id: "https://ps.example".into(),
            dwk: "aauth-person.json".into(),
            kid: "key-1".into()
        }
    );

    let header =
        build_jwks_uri_signature_key("sig", "https://ps.example", "aauth-person.json", "key-2");
    let req = request(&server, &header, None);
    let resolver2 = |_: &str, _: &str, _: Option<&str>| {
        let mut jwk = SigningKey::from_p256_scalar(&[11; 32])
            .unwrap()
            .public_jwk();
        jwk.kid = Some("key-1".into());
        Some(Jwks::new([jwk]))
    };
    let err = verify_signed_request(
        &req,
        &resolver2,
        &AcceptedSchemes::all(),
        &VerifyOptions::at(NOW),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::UnknownKey);

    let header =
        build_jwks_uri_signature_key("sig", "http://ps.example", "aauth-person.json", "key-1");
    let req = request(&server, &header, None);
    let err = verify_signed_request(
        &req,
        &resolver2,
        &AcceptedSchemes::all(),
        &VerifyOptions::at(NOW),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidKey);
}

#[test]
fn generic_jwt_scheme_uses_cnf_jwk() {
    let setup = Setup::new(SigningKey::from_p384_scalar(&[12; 48]).unwrap());
    let header = build_jwt_signature_key("sig", &setup.agent_token());
    let req = request(&setup.agent, &header, None);
    let (_, resolved) = verify_signed_request(
        &req,
        &setup.resolver(),
        &AcceptedSchemes::aauth_agent(),
        &VerifyOptions::at(NOW),
    )
    .unwrap();
    assert_eq!(resolved.key, setup.agent.verifying_key());
    assert_eq!(
        resolved.jwt.unwrap().claim_str("sub"),
        Some("aauth:assistant@agent.example")
    );
}

#[test]
fn jkt_jwt_delegation() {
    let enclave = SigningKey::from_p256_scalar(&[13; 32]).unwrap();
    let ephemeral = SigningKey::from_ed25519_seed(&[14; 32]);
    let token = build_jkt_jwt(&enclave, &ephemeral.public_jwk(), NOW - 5, NOW + 600).unwrap();
    let header = build_jkt_jwt_signature_key("sig", &token);
    let req = request(&ephemeral, &header, None);
    let (_, resolved) = verify_signed_request(
        &req,
        &no_keys,
        &AcceptedSchemes::all(),
        &VerifyOptions::at(NOW),
    )
    .unwrap();
    assert_eq!(resolved.key, ephemeral.verifying_key());

    // The enclave key itself does not sign requests.
    let req = request(&enclave, &header, None);
    assert_eq!(
        verify_signed_request(
            &req,
            &no_keys,
            &AcceptedSchemes::all(),
            &VerifyOptions::at(NOW)
        )
        .unwrap_err()
        .code(),
        ErrorCode::InvalidSignature
    );

    // Expired delegation.
    let old = build_jkt_jwt(&enclave, &ephemeral.public_jwk(), NOW - 900, NOW - 300).unwrap();
    let req = request(&ephemeral, &build_jkt_jwt_signature_key("sig", &old), None);
    assert_eq!(
        verify_signed_request(
            &req,
            &no_keys,
            &AcceptedSchemes::all(),
            &VerifyOptions::at(NOW)
        )
        .unwrap_err()
        .code(),
        ErrorCode::ExpiredJwt
    );
}

fn forge_jkt(header: Value, claims: Value, key: &SigningKey) -> String {
    use base64::Engine as _;
    let enc = |v: &Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    };
    let input = format!("{}.{}", enc(&header), enc(&claims));
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

#[test]
fn jkt_jwt_rejects_wrong_issuer_and_typ() {
    let enclave = SigningKey::from_ed25519_seed(&[15; 32]);
    let ephemeral = SigningKey::from_ed25519_seed(&[16; 32]);
    let mut public: Jwk = enclave.public_jwk();
    public.kid = None;
    let claims = |iss: String| json!({"iss": iss, "iat": NOW, "exp": NOW + 60, "cnf": {"jwk": ephemeral.public_jwk().to_value()}});
    let good_iss = format!("urn:jkt:sha-256:{}", public.thumbprint().unwrap());
    let cases = [
        (
            json!({"typ": "jkt-s256+jwt", "alg": "Ed25519", "jwk": public.to_value()}),
            claims("urn:jkt:sha-256:AAAA".into()),
        ),
        (
            json!({"typ": "jwt", "alg": "Ed25519", "jwk": public.to_value()}),
            claims(good_iss.clone()),
        ),
        (
            json!({"typ": "jkt-s512+jwt", "alg": "Ed25519", "jwk": public.to_value()}),
            claims(good_iss.clone()),
        ),
        (
            json!({"typ": "jkt-s256+jwt", "alg": "EdDSA", "jwk": public.to_value()}),
            claims(good_iss.clone()),
        ),
    ];
    for (header, claims) in cases {
        let token = forge_jkt(header, claims, &enclave);
        let req = request(
            &ephemeral,
            &build_jkt_jwt_signature_key("sig", &token),
            None,
        );
        let err = verify_signed_request(
            &req,
            &no_keys,
            &AcceptedSchemes::all(),
            &VerifyOptions::at(NOW),
        )
        .unwrap_err();
        assert!(
            matches!(
                err.code(),
                ErrorCode::InvalidJwt | ErrorCode::UnsupportedAlgorithm
            ),
            "{err:?}"
        );
    }
    // SHA-512 issuer form.
    let iss = format!("urn:jkt:sha-512:{}", public.thumbprint_sha512().unwrap());
    let token = forge_jkt(
        json!({"typ": "jkt-s512+jwt", "alg": "Ed25519", "jwk": public.to_value()}),
        claims(iss),
        &enclave,
    );
    let req = request(
        &ephemeral,
        &build_jkt_jwt_signature_key("sig", &token),
        None,
    );
    verify_signed_request(
        &req,
        &no_keys,
        &AcceptedSchemes::all(),
        &VerifyOptions::at(NOW),
    )
    .unwrap();
}

#[test]
fn x509_is_parsed_but_not_verified() {
    let header = build_x509_signature_key("sig", "https://ca.example/cert.pem", &[1, 2, 3]);
    assert_eq!(
        header,
        r#"sig=x509;x5u="https://ca.example/cert.pem";x5t=:AQID:"#
    );
    let member = parse_signature_key(&header, "sig").unwrap();
    assert_eq!(
        member.parse_scheme().unwrap(),
        SignatureKeyScheme::X509 {
            x5u: "https://ca.example/cert.pem".into(),
            x5t: vec![1, 2, 3]
        }
    );
    let key = SigningKey::from_ed25519_seed(&[17; 32]);
    let req = request(&key, &header, None);
    assert_eq!(
        verify_signed_request(
            &req,
            &no_keys,
            &AcceptedSchemes::all(),
            &VerifyOptions::at(NOW)
        )
        .unwrap_err()
        .code(),
        ErrorCode::UnsupportedScheme
    );
}

#[test]
fn aauth_go_signature_key_vectors_parse_by_scheme() {
    for case in common::cases("signature-key.json") {
        let header = case["header"].as_str().unwrap();
        let Ok(member) = parse_signature_key(header, "sig") else {
            assert_eq!(case["error"], "invalid_signature", "{header}");
            continue;
        };
        if let Some(scheme) = case["scheme"].as_str() {
            assert_eq!(member.scheme, scheme);
        }
        match member.parse_scheme() {
            Ok(SignatureKeyScheme::Jwt { jwt }) => {
                assert_eq!(Some(jwt.as_str()), case["params"]["jwt"].as_str());
            }
            Ok(SignatureKeyScheme::JwksUri { id, dwk, kid }) => {
                assert_eq!(json!({"id": id, "dwk": dwk, "kid": kid}), case["params"]);
            }
            Ok(SignatureKeyScheme::Hwk { jwk }) => {
                assert_eq!(Some(jwk.kty.as_str()), case["params"]["kty"].as_str());
                assert_eq!(jwk.x.as_deref(), case["params"]["x"].as_str());
            }
            Ok(other) => panic!("unexpected scheme {other:?}"),
            Err(err) => {
                assert_eq!(
                    Some(err.code().as_str()),
                    case["error"].as_str(),
                    "{header}"
                );
            }
        }
    }
}
