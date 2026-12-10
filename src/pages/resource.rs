//! The resource-side check of an incoming AAuth request
//! (draft-hardt-oauth-aauth-protocol-11 Section 11.3).

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::identifiers::is_server_identifier;
use crate::molecules::keys::VerifyingKey;
use crate::molecules::request::HttpRequest;
use crate::molecules::signature_input::parse_signature_input;
use crate::molecules::signature_key::parse_signature_key;
use crate::organisms::http_signature::{
    AAUTH_REQUIRED_COMPONENTS, DEFAULT_SIGNATURE_WINDOW, VerifiedSignature, VerifyOptions,
    verify_request_signature,
};
use crate::organisms::jws::decode_unverified;
use crate::templates::tokens::{
    JwksResolver, RevocationChecker, TokenType, TokenValidation, VerifiedToken, verify_token_with,
};

/// What a resource requires from a request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Requirements {
    /// Require an agent token (agent identity only).
    pub agent_token: bool,
    /// Require an auth token.
    pub auth_token: bool,
    /// Require a person token.
    pub person_token: bool,
    /// Scopes the token must carry (`insufficient_scope` otherwise).
    pub scopes: Vec<String>,
}

/// A verified request.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedRequest {
    /// The token from `Signature-Key`.
    pub token: VerifiedToken,
    /// The HTTP signature.
    pub signature: VerifiedSignature,
}

impl VerifiedRequest {
    /// The agent identifier for agent tokens.
    pub fn agent_id(&self) -> Option<&str> {
        (self.token.token_type == TokenType::Agent)
            .then(|| self.token.subject())
            .flatten()
    }
    /// The directed user identifier for auth and person tokens.
    pub fn user_sub(&self) -> Option<&str> {
        (self.token.token_type != TokenType::Agent)
            .then(|| self.token.subject())
            .flatten()
    }
    /// The person server (`ps`, or `iss` for person tokens).
    pub fn person_server(&self) -> Option<&str> {
        self.token.claim_str("ps").or_else(|| {
            (self.token.token_type == TokenType::Person)
                .then(|| self.token.issuer())
                .flatten()
        })
    }
}

/// Verifies AAuth requests for one resource.
#[derive(Debug, Clone)]
pub struct ResourceVerifier<R> {
    resolver: R,
    canonical_authorities: Vec<String>,
    resource_id: Option<String>,
    trusted_auth_servers: Vec<String>,
    trusted_person_servers: Option<Vec<String>>,
    additional_components: Vec<String>,
    signature_window: i64,
}

impl<R: JwksResolver> ResourceVerifier<R> {
    /// A verifier that accepts requests to `canonical_authorities` (for
    /// example `resource.example`) and resolves issuer keys with `resolver`.
    pub fn new<I, S>(resolver: R, canonical_authorities: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            resolver,
            canonical_authorities: canonical_authorities.into_iter().map(Into::into).collect(),
            resource_id: None,
            trusted_auth_servers: Vec::new(),
            trusted_person_servers: None,
            additional_components: Vec::new(),
            signature_window: DEFAULT_SIGNATURE_WINDOW,
        }
    }

    /// The resource identifier used as expected `aud`. Default: the request origin.
    pub fn with_resource_id(mut self, resource_id: &str) -> Self {
        self.resource_id = Some(resource_id.into());
        self
    }

    /// Accept auth tokens from this issuer.
    pub fn trust_auth_server(mut self, issuer: &str) -> Self {
        self.trusted_auth_servers.push(issuer.into());
        self
    }

    /// Accept person tokens from this issuer. If never called, the trusted
    /// auth servers are used.
    pub fn trust_person_server(mut self, issuer: &str) -> Self {
        self.trusted_person_servers
            .get_or_insert_with(Vec::new)
            .push(issuer.into());
        self
    }

    /// Require one more covered component.
    pub fn with_additional_component(mut self, component: &str) -> Self {
        self.additional_components.push(component.into());
        self
    }

    /// Set the signature window in seconds.
    pub fn with_signature_window(mut self, seconds: i64) -> Self {
        self.signature_window = seconds;
        self
    }

    fn trusted_person_servers(&self) -> &[String] {
        self.trusted_person_servers
            .as_deref()
            .unwrap_or(&self.trusted_auth_servers)
    }

    /// Verify a request at time `now` (Unix seconds).
    ///
    /// Order: canonical authority, `Signature-Input` label, the
    /// `Signature-Key` member for that label (`invalid_signature` if
    /// unusable, `unsupported_scheme` for schemes other than `jwt`), token
    /// type and trusted issuer, full token verification, then the HTTP
    /// signature with the token's `cnf.jwk`, then requirements and scopes.
    pub fn verify(
        &self,
        request: &HttpRequest,
        requirements: &Requirements,
        now: i64,
    ) -> Result<VerifiedRequest> {
        self.verify_with(request, requirements, now, None)
    }

    /// [`Self::verify`] plus a revocation check of the request token
    /// (`revoked_jwt`).
    pub fn verify_with(
        &self,
        request: &HttpRequest,
        requirements: &Requirements,
        now: i64,
        revocation: Option<&dyn RevocationChecker>,
    ) -> Result<VerifiedRequest> {
        let target = request.target()?;
        if !self
            .canonical_authorities
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&target.authority))
        {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                "request authority is not canonical",
            ));
        }
        let resource = self
            .resource_id
            .clone()
            .unwrap_or_else(|| format!("{}://{}", target.scheme, target.authority));
        if !is_server_identifier(&resource) {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                "resource identifier is not a server identifier",
            ));
        }
        let input = request.header("signature-input").unwrap_or_default();
        let label = parse_signature_input(&input, None)?.label().to_owned();
        let signature_key = request.header("signature-key").unwrap_or_default();
        let member = parse_signature_key(&signature_key, &label)?;
        let jwt = member.require_jwt()?;

        let unverified = decode_unverified(jwt)?;
        let token_type = unverified
            .typ()
            .and_then(TokenType::from_typ)
            .filter(|t| *t != TokenType::Resource)
            .ok_or_else(|| Error::new(ErrorCode::InvalidJwt, "unexpected request token type"))?;
        let iss = unverified.claim_str("iss").unwrap_or_default();
        if token_type == TokenType::Auth && !self.trusted_auth_servers.iter().any(|s| s == iss) {
            return Err(Error::new(
                ErrorCode::InvalidJwt,
                "untrusted auth token issuer",
            ));
        }
        if token_type == TokenType::Person
            && !self.trusted_person_servers().iter().any(|s| s == iss)
        {
            return Err(Error::new(
                ErrorCode::InvalidJwt,
                "untrusted person token issuer",
            ));
        }
        let validation = TokenValidation {
            expected_type: Some(token_type),
            expected_audience: Some(resource),
            now: Some(now),
            ..TokenValidation::default()
        };
        let token = verify_token_with(jwt, &self.resolver, &validation, revocation)?;
        let jwk = token
            .confirmation_key
            .as_ref()
            .ok_or_else(|| Error::new(ErrorCode::InvalidJwt, "missing cnf.jwk"))?;
        let key = VerifyingKey::from_jwk(jwk)?;
        let mut required: Vec<String> = AAUTH_REQUIRED_COMPONENTS.map(String::from).to_vec();
        required.extend(self.additional_components.iter().cloned());
        let options = VerifyOptions {
            required_components: required,
            label: Some(label),
            key_id: jwk.kid.clone(),
            ..VerifyOptions::at(now).with_window(self.signature_window)
        };
        let signature = verify_request_signature(request, &key, &options)?;

        let unmet = |m: &str| Err(Error::new(ErrorCode::InvalidRequest, m));
        if requirements.auth_token && token_type != TokenType::Auth {
            return unmet("auth token required");
        }
        if requirements.person_token && token_type != TokenType::Person {
            return unmet("person token required");
        }
        if requirements.agent_token && token_type != TokenType::Agent {
            return unmet("agent token required");
        }
        let scopes = token.scopes();
        if !requirements
            .scopes
            .iter()
            .all(|s| scopes.contains(&s.as_str()))
        {
            return Err(Error::new(
                ErrorCode::InsufficientScope,
                "insufficient scope",
            ));
        }
        Ok(VerifiedRequest { token, signature })
    }
}
