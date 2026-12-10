//! Shared test helpers and the loader for the aauth-go v0.3.0 vectors.
//!
//! The vectors in tests/vectors/aauth-go/ are verbatim copies from aauth-go
//! (MIT, Copyright (c) 2026 AAuth). `load` checks the SHA-256 of every file
//! against the pins below, so a local edit fails loudly.
#![allow(dead_code)]

use ais_aauth::{
    Error, HttpRequest, Jwk, Jwks, SigningKey, TokenValidation, VerifiedToken, VerifyOptions,
    VerifyingKey, decode_unverified, verify_request_signature, verify_token,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// SHA-256 of the files as published in aauth-go v0.3.0.
pub const SHA256: [(&str, &str); 3] = [
    (
        "http-signature.json",
        "d37870542ce41136e80e2e170483ebfa31e6ab6f1a5ae56f7aa960b43173b691",
    ),
    (
        "jwt.json",
        "5778abc224a1774f45d228d37039c293db51989a7ab7981cf755be47a446cfe0",
    ),
    (
        "signature-key.json",
        "ab8aea985d7d3a10595aa774192f76db6998f26abc2a1acc4cb2de0cbd3375e8",
    ),
];

pub fn vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/aauth-go")
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Load a vector file after checking its pinned digest.
pub fn load(name: &str) -> Value {
    let raw = std::fs::read(vector_dir().join(name)).expect("vector file");
    let pinned = SHA256
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, d)| *d)
        .expect("vector file is not pinned");
    assert_eq!(
        hex(Sha256::digest(&raw).as_slice()),
        pinned,
        "{name} was modified"
    );
    serde_json::from_slice(&raw).expect("vector JSON")
}

pub fn cases(name: &str) -> Vec<Value> {
    load(name)["cases"].as_array().expect("cases").clone()
}

pub fn case(name: &str, case_name: &str) -> Value {
    cases(name)
        .into_iter()
        .find(|c| c["name"] == case_name)
        .unwrap_or_else(|| panic!("no vector {case_name}"))
}

pub fn private_jwk(value: &Value) -> Jwk {
    Jwk::from_value(value).expect("jwk")
}

pub fn public_jwk(value: &Value) -> Jwk {
    private_jwk(value).to_public()
}

pub fn signing_key(value: &Value) -> SigningKey {
    SigningKey::from_jwk(&private_jwk(value)).expect("signing key")
}

fn set(request: &mut HttpRequest, headers: &Value) {
    if let Some(map) = headers.as_object() {
        for (k, v) in map {
            request.set_header(k, v.as_str().expect("header value"));
        }
    }
}

fn non_empty(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| !s.is_empty())
}

/// The request of an http-signature vector, with tampering applied.
pub fn vector_request(case: &Value, with_signature: bool) -> HttpRequest {
    let req = &case["request"];
    let tamper = &case["tamper"];
    let method = non_empty(&tamper["method"])
        .or(req["method"].as_str())
        .unwrap();
    let url = non_empty(&tamper["url"]).or(req["url"].as_str()).unwrap();
    let mut request = HttpRequest::new(method, url);
    set(&mut request, &req["headers"]);
    set(&mut request, &tamper["headers"]);
    if with_signature {
        set(&mut request, &case["signed"]);
    }
    let body = tamper["body"].as_str().or(req["body"].as_str());
    if let Some(body) = body {
        request.body = Some(body.as_bytes().to_vec());
    }
    request
}

pub fn created(case: &Value) -> i64 {
    case["signed"]["Signature-Input"]
        .as_str()
        .and_then(|s| s.split("created=").nth(1))
        .and_then(|s| s.parse().ok())
        .expect("created")
}

/// Run an http-signature vector and return "valid" or the error code.
pub fn run_http_vector(case: &Value) -> String {
    let check = &case["verify"];
    let request = vector_request(case, true);
    let mut options = VerifyOptions::at(created(case) + check["at_offset"].as_i64().unwrap_or(0));
    if let Some(w) = check["window_seconds"].as_i64() {
        options.window = w;
    }
    if check["require_body_coverage"].as_bool() == Some(true) {
        options.require_body_coverage = true;
    }
    if let Some(extra) = check["required_components"].as_array() {
        for c in extra {
            options.required_components.push(c.as_str().unwrap().into());
        }
    }
    let key = VerifyingKey::from_jwk(&public_jwk(&case["signing_key"])).expect("key");
    match verify_request_signature(&request, &key, &options) {
        Ok(_) => "valid".into(),
        Err(e) => e.code().as_str().into(),
    }
}

/// Verify a jwt vector token at iat + 1 with the vector's key as JWKS.
pub fn verify_jwt_vector(case: &Value) -> Result<VerifiedToken, Error> {
    let token = case["token"].as_str().expect("token");
    let iat = decode_unverified(token)?
        .claims
        .get("iat")
        .and_then(Value::as_i64)
        .unwrap_or(1_767_225_600);
    let jwks = Jwks::new([public_jwk(&case["signing_key"])]);
    let validation = TokenValidation {
        now: Some(iat + 1),
        expected_audience: case["audience"].as_str().map(String::from),
        ..TokenValidation::default()
    };
    verify_token(token, &jwks, &validation)
}

/// A JWKS resolver that serves fixed key sets per issuer.
pub fn resolver(
    issuers: Vec<(&'static str, Jwks)>,
) -> impl Fn(&str, &str, Option<&str>) -> Option<Jwks> {
    move |iss: &str, _dwk: &str, _kid: Option<&str>| {
        issuers
            .iter()
            .find(|(i, _)| *i == iss)
            .map(|(_, j)| j.clone())
    }
}

pub const NOW: i64 = 1_800_000_000;
pub const AGENT_SERVER: &str = "https://agent.example";
pub const PERSON_SERVER: &str = "https://ps.example";

/// Keys and tokens for an end-to-end flow.
pub struct Setup {
    pub agent_server: SigningKey,
    pub person_server: SigningKey,
    pub agent: SigningKey,
}

impl Setup {
    pub fn new(agent: SigningKey) -> Self {
        Self {
            agent_server: SigningKey::from_ed25519_seed(&[1; 32]),
            person_server: SigningKey::from_ed25519_seed(&[2; 32]),
            agent,
        }
    }

    fn jwks(key: &SigningKey, kid: &str) -> Jwks {
        let mut jwk = key.public_jwk();
        jwk.kid = Some(kid.into());
        Jwks::new([jwk])
    }

    pub fn resolver(&self) -> impl Fn(&str, &str, Option<&str>) -> Option<Jwks> + use<> {
        resolver(vec![
            (AGENT_SERVER, Self::jwks(&self.agent_server, "as-1")),
            (PERSON_SERVER, Self::jwks(&self.person_server, "ps-1")),
        ])
    }

    pub fn agent_token(&self) -> String {
        ais_aauth::TokenBuilder::agent(AGENT_SERVER)
            .subject("aauth:assistant@agent.example")
            .jti("agent-1")
            .lifetime(NOW - 10, NOW + 3600)
            .confirmation_key(&self.agent.public_jwk())
            .sign(&self.agent_server, "as-1")
            .unwrap()
    }

    pub fn person_token(&self, extra: &[(&str, Value)]) -> String {
        let mut b = ais_aauth::TokenBuilder::person(PERSON_SERVER)
            .subject("user-1")
            .audience("https://resource.example")
            .jti("pt-1")
            .lifetime(NOW - 10, NOW + 600)
            .confirmation_key(&self.agent.public_jwk());
        for (k, v) in extra {
            b = b.claim(k, v.clone());
        }
        b.sign(&self.person_server, "ps-1").unwrap()
    }

    pub fn auth_token(&self, scope: &str) -> String {
        ais_aauth::TokenBuilder::auth_from_person_server(PERSON_SERVER)
            .subject("user-1")
            .audience("https://resource.example")
            .jti("at-1")
            .claim("scope", scope.into())
            .lifetime(NOW - 10, NOW + 600)
            .confirmation_key(&self.agent.public_jwk())
            .sign(&self.person_server, "ps-1")
            .unwrap()
    }

    /// A signed request carrying `token` in Signature-Key.
    pub fn request(&self, token: &str) -> HttpRequest {
        let mut request = HttpRequest::new("POST", "https://resource.example/api/documents?x=1")
            .with_header("Content-Type", "application/json")
            .with_body(br#"{"q":1}"#.to_vec());
        let sk = ais_aauth::build_jwt_signature_key("sig", token);
        ais_aauth::sign_request(
            &mut request,
            &self.agent,
            &sk,
            &ais_aauth::SignOptions::new(NOW),
        )
        .unwrap();
        request
    }
}
