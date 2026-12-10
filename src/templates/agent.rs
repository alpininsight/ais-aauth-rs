//! The agent side (draft-hardt-oauth-aauth-protocol-11): request signing
//! with the `jwt` scheme, choosing the credential for a challenge, and the
//! person server exchanges for auth and person tokens, all without I/O.
//!
//! A token exchange runs in three steps:
//!
//! 1. [`prepare_token_exchange`] verifies the agent token, the optional
//!    sub-agent and upstream tokens and the resource token, and builds the
//!    request parameters;
//! 2. the caller sends them with [`build_person_server_request`] to the
//!    person server's `auth_token_endpoint` and reads the answer with
//!    [`interpret_person_server_response`] (polling with
//!    [`crate::organisms::poller::Poller`] on 202);
//! 3. [`PreparedExchange::check_auth_token`] verifies the returned token
//!    and its bindings.

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::identifiers::is_server_identifier;
use crate::atoms::json::parse_object;
use crate::molecules::jwk::{Jwk, JwksResolver};
use crate::molecules::keys::SigningKey;
use crate::molecules::request::HttpRequest;
use crate::molecules::requirement::{AAuthChallenge, Requirement};
use crate::molecules::response::HttpResponse;
use crate::molecules::signature_key::build_jwt_signature_key;
use crate::organisms::http_signature::{DEFAULT_LABEL, SignOptions, SignedHeaders, sign_request};
use crate::organisms::poller::pending_location;
use crate::templates::delegation::{
    RecipientRole, UpstreamValidation, verify_subagent_token, verify_upstream_token,
};
use crate::templates::issuance::{ResourceTokenValidation, verify_resource_token};
use crate::templates::tokens::{TokenType, TokenValidation, VerifiedToken, verify_token};
use serde_json::{Map, Value};

/// Who receives a signed agent request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recipient {
    /// A resource.
    Resource,
    /// A person server.
    PersonServer,
    /// An access server.
    AccessServer,
    /// A revocation endpoint.
    Revocation,
}

/// Signs agent requests with the `jwt` Signature-Key scheme. Requests to
/// servers (not resources) with a body also cover `content-digest` and
/// `content-type`.
#[derive(Debug, Clone)]
pub struct AgentRequestSigner {
    key: SigningKey,
    agent_token: Option<String>,
}

impl AgentRequestSigner {
    /// A signer for `key`, optionally with a default agent token.
    pub fn new(key: SigningKey, agent_token: Option<&str>) -> Self {
        Self {
            key,
            agent_token: agent_token.map(String::from),
        }
    }

    /// The public key (`cnf.jwk` of the tokens).
    pub fn public_jwk(&self) -> Jwk {
        self.key.public_jwk()
    }

    /// Sign `request` in place with `token` (or the agent token).
    pub fn sign(
        &self,
        request: &mut HttpRequest,
        recipient: Recipient,
        token: Option<&str>,
        now: i64,
        additional_components: &[&str],
    ) -> Result<SignedHeaders> {
        let token = token
            .or(self.agent_token.as_deref())
            .ok_or_else(|| Error::new(ErrorCode::InvalidRequest, "a token is required"))?;
        let mut options = SignOptions::new(now);
        for c in additional_components {
            options = options.with_additional_component(c);
        }
        if request.body.is_some() && recipient != Recipient::Resource {
            options = options
                .with_additional_component("content-digest")
                .with_additional_component("content-type");
        }
        let signature_key = build_jwt_signature_key(DEFAULT_LABEL, token);
        sign_request(request, &self.key, &signature_key, &options)
    }
}

/// The tokens an agent holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Credentials {
    /// An agent token.
    pub agent_token: bool,
    /// An auth token for the resource.
    pub auth_token: bool,
    /// A person token for the resource.
    pub person_token: bool,
}

/// Check that the agent can answer a token challenge. Returns the token
/// type to sign with. Deferred requirements and missing tokens are errors
/// (`unsupported_requirement` and `invalid_request`).
pub fn select_credential(challenge: &AAuthChallenge, held: Credentials) -> Result<TokenType> {
    let (has, ty) = match challenge.requirement {
        Requirement::AgentToken => (held.agent_token, TokenType::Agent),
        Requirement::PersonToken => (held.person_token, TokenType::Person),
        Requirement::AuthToken => (held.auth_token, TokenType::Auth),
        other => {
            return Err(Error::new(
                ErrorCode::UnsupportedRequirement,
                format!("{} is not a credential requirement", other.as_str()),
            ));
        }
    };
    if !has {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            format!("no token for {}", challenge.requirement.as_str()),
        ));
    }
    Ok(ty)
}

/// A signed JSON `POST` to a person server endpoint.
pub fn build_person_server_request(
    endpoint: &str,
    params: &Map<String, Value>,
    signer: &AgentRequestSigner,
    agent_token: &str,
    now: i64,
) -> Result<HttpRequest> {
    let body = serde_json::to_vec(params)
        .map_err(|_| Error::new(ErrorCode::InvalidRequest, "parameters are not serialisable"))?;
    let mut request = HttpRequest::new("POST", endpoint)
        .with_header("Content-Type", "application/json")
        .with_body(body);
    signer.sign(
        &mut request,
        Recipient::PersonServer,
        Some(agent_token),
        now,
        &[],
    )?;
    Ok(request)
}

/// The answer of a person server endpoint.
#[derive(Debug, Clone, PartialEq)]
pub enum PersonServerReply {
    /// 200 with a JSON object.
    Done(Map<String, Value>),
    /// 202: poll `location` (same origin as the endpoint).
    Pending {
        /// The pending URL.
        location: String,
    },
}

/// Read a person server answer. Non-200 answers are errors with the
/// body's `error` code (default `server_error`).
pub fn interpret_person_server_response(
    endpoint: &str,
    response: &HttpResponse,
) -> Result<PersonServerReply> {
    match response.status {
        202 => {
            let location = response
                .header("location")
                .ok_or_else(|| Error::new(ErrorCode::InvalidResponse, "202 without Location"))?;
            Ok(PersonServerReply::Pending {
                location: pending_location(endpoint, &location)?,
            })
        }
        200 => parse_object(&response.body)
            .map(PersonServerReply::Done)
            .ok_or_else(|| Error::new(ErrorCode::InvalidResponse, "response is not a JSON object")),
        _ => {
            let body = response.json_object();
            let code = body
                .get("error")
                .and_then(Value::as_str)
                .and_then(ErrorCode::from_wire)
                .unwrap_or(ErrorCode::ServerError);
            let detail = body
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("person server request failed");
            Err(Error::new(code, detail))
        }
    }
}

fn mismatch(message: &str) -> Error {
    Error::new(ErrorCode::InvalidResponse, message)
}

fn exp(token: &VerifiedToken) -> i64 {
    token
        .claims
        .get("exp")
        .and_then(Value::as_i64)
        .unwrap_or(i64::MIN)
}

fn verify_own_agent_token<R: JwksResolver + ?Sized>(
    agent_token: &str,
    signing_jwk: &Jwk,
    resolver: &R,
    now: i64,
) -> Result<VerifiedToken> {
    let validation = TokenValidation {
        expected_type: Some(TokenType::Agent),
        request_signing_jwk: Some(signing_jwk.clone()),
        now: Some(now),
        ..TokenValidation::default()
    };
    let agent = verify_token(agent_token, resolver, &validation)?;
    if agent.claims.contains_key("parent_agent") {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "sub-agents use parent-mediated authorization",
        ));
    }
    Ok(agent)
}

/// Input for [`prepare_token_exchange`].
#[derive(Debug, Clone)]
pub struct TokenExchangeInput<'a> {
    /// The resource token from the challenge.
    pub resource_token: &'a str,
    /// The person or auth token the agent presented to the resource.
    pub presented_token: &'a str,
    /// The agent token.
    pub agent_token: &'a str,
    /// The resource identifier (resource token `iss`, auth token `aud`).
    pub resource: &'a str,
    /// The person server.
    pub person_server: &'a str,
    /// A sub-agent token, when exchanging for a sub-agent.
    pub subagent_token: Option<&'a str>,
    /// An upstream token for call chaining.
    pub upstream_token: Option<&'a str>,
    /// Extra request parameters.
    pub extra: Map<String, Value>,
    /// Verification time.
    pub now: i64,
}

/// A verified exchange, ready to send.
#[derive(Debug, Clone)]
pub struct PreparedExchange {
    /// The parameters for the `auth_token_endpoint`.
    pub params: Map<String, Value>,
    key: Jwk,
    resource: String,
    person_server: String,
    resource_token: VerifiedToken,
    limits: Vec<i64>,
    upstream_mission: Option<Option<Value>>,
    now: i64,
}

/// Verify the inputs of an exchange and build its parameters.
pub fn prepare_token_exchange<R: JwksResolver + ?Sized>(
    input: &TokenExchangeInput<'_>,
    signer: &AgentRequestSigner,
    resolver: &R,
) -> Result<PreparedExchange> {
    if !is_server_identifier(input.person_server) {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "person server is not a server identifier",
        ));
    }
    let now = input.now;
    let agent = verify_own_agent_token(input.agent_token, &signer.public_jwk(), resolver, now)?;
    let mut key = signer.public_jwk();
    let mut limits = vec![exp(&agent)];
    if let Some(sub) = input.subagent_token {
        let child = verify_subagent_token(input.agent_token, sub, resolver, now)?;
        key = child
            .confirmation_key
            .clone()
            .ok_or_else(|| mismatch("sub-agent without cnf"))?;
        limits.push(exp(&child));
    }
    let mut upstream_mission = None;
    if let Some(up) = input.upstream_token {
        let upstream = verify_upstream_token(
            up,
            input.agent_token,
            resolver,
            &UpstreamValidation {
                person_server: input.person_server,
                recipient_role: Some(RecipientRole::AccessServer),
                now,
                ..UpstreamValidation::default()
            },
        )?;
        limits.push(exp(&upstream));
        upstream_mission = Some(upstream.claims.get("mission_s256").cloned());
    }
    let jkt = key.thumbprint()?;
    let rt = verify_resource_token(
        input.resource_token,
        input.presented_token,
        resolver,
        &ResourceTokenValidation {
            expected_issuer: Some(input.resource),
            expected_person_server: Some(input.person_server),
            expected_agent_jkt: Some(&jkt),
            now,
            ..ResourceTokenValidation::default()
        },
    )?;
    let presented = verify_token(
        input.presented_token,
        resolver,
        &TokenValidation {
            now: Some(now),
            ..TokenValidation::default()
        },
    )?;
    limits.push(exp(&presented));
    let mut params = input.extra.clone();
    params.insert("resource_token".into(), input.resource_token.into());
    params.insert("presented_token".into(), input.presented_token.into());
    if let Some(hint) = rt.claims.get("login_hint") {
        params.insert("login_hint".into(), hint.clone());
    }
    if let Some(s) = input.subagent_token {
        params.insert("subagent_token".into(), s.into());
    }
    if let Some(u) = input.upstream_token {
        params.insert("upstream_token".into(), u.into());
    }
    Ok(PreparedExchange {
        params,
        key,
        resource: input.resource.into(),
        person_server: input.person_server.into(),
        resource_token: rt,
        limits,
        upstream_mission,
        now,
    })
}

impl PreparedExchange {
    /// The key the auth token must be bound to (the sub-agent key when
    /// exchanging for a sub-agent).
    pub fn confirmation_key(&self) -> &Jwk {
        &self.key
    }

    /// Verify the `auth_token` of a 200 body: issued by the resource
    /// token's `aud`, for the resource, bound to the key, same `sub`,
    /// `ps`, `mission_s256` and `tenant` as the resource token (and the
    /// upstream mission), and not outliving any dependency. Binding
    /// errors are `invalid_response`.
    pub fn check_auth_token<R: JwksResolver + ?Sized>(
        &self,
        body: &Map<String, Value>,
        resolver: &R,
    ) -> Result<String> {
        let token = body
            .get("auth_token")
            .and_then(Value::as_str)
            .ok_or_else(|| mismatch("response missing auth_token"))?;
        let rt = &self.resource_token;
        let validation = TokenValidation {
            expected_type: Some(TokenType::Auth),
            expected_issuer: rt.claim_str("aud").map(String::from),
            expected_audience: Some(self.resource.clone()),
            request_signing_jwk: Some(self.key.clone()),
            now: Some(self.now),
            ..TokenValidation::default()
        };
        let at = verify_token(token, resolver, &validation)?;
        if at.subject() != rt.subject() || at.claim_str("ps") != Some(self.person_server.as_str()) {
            return Err(mismatch("auth token person binding mismatch"));
        }
        for name in ["mission_s256", "tenant"] {
            if at.claims.get(name) != rt.claims.get(name) {
                return Err(mismatch("auth token context mismatch"));
            }
        }
        if let Some(m) = &self.upstream_mission
            && at.claims.get("mission_s256") != m.as_ref()
        {
            return Err(mismatch("downstream mission does not match the upstream"));
        }
        if self.limits.iter().any(|l| exp(&at) > *l) {
            return Err(mismatch("auth token outlives a dependency"));
        }
        Ok(token.to_owned())
    }
}

/// Input for [`prepare_person_token_request`].
#[derive(Debug, Clone)]
pub struct PersonTokenInput<'a> {
    /// The person server.
    pub person_server: &'a str,
    /// The resource the person token is for.
    pub resource: &'a str,
    /// The agent token.
    pub agent_token: &'a str,
    /// A sub-agent token.
    pub subagent_token: Option<&'a str>,
    /// An upstream token for call chaining.
    pub upstream_token: Option<&'a str>,
    /// Extra request parameters (for example `mission_s256`).
    pub extra: Map<String, Value>,
    /// Verification time.
    pub now: i64,
}

/// A verified person token request, ready to send.
#[derive(Debug, Clone)]
pub struct PreparedPersonTokenRequest {
    /// The parameters for the `person_token_endpoint`.
    pub params: Map<String, Value>,
    key: Jwk,
    person_server: String,
    resource: String,
    limits: Vec<i64>,
    now: i64,
}

/// Verify the inputs of a person token request and build its parameters
/// (`resource`, and `mission_s256` from an upstream token).
pub fn prepare_person_token_request<R: JwksResolver + ?Sized>(
    input: &PersonTokenInput<'_>,
    signer: &AgentRequestSigner,
    resolver: &R,
) -> Result<PreparedPersonTokenRequest> {
    if !is_server_identifier(input.person_server) || !is_server_identifier(input.resource) {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "not a server identifier",
        ));
    }
    let now = input.now;
    let agent = verify_own_agent_token(input.agent_token, &signer.public_jwk(), resolver, now)?;
    let mut key = signer.public_jwk();
    let mut limits = vec![exp(&agent)];
    let mut params = input.extra.clone();
    if let Some(sub) = input.subagent_token {
        let child = verify_subagent_token(input.agent_token, sub, resolver, now)?;
        key = child
            .confirmation_key
            .clone()
            .ok_or_else(|| mismatch("sub-agent without cnf"))?;
        limits.push(exp(&child));
        params.insert("subagent_token".into(), sub.into());
    }
    if let Some(up) = input.upstream_token {
        let upstream = verify_upstream_token(
            up,
            input.agent_token,
            resolver,
            &UpstreamValidation {
                person_server: input.person_server,
                recipient_role: Some(RecipientRole::AccessServer),
                now,
                ..UpstreamValidation::default()
            },
        )?;
        limits.push(exp(&upstream));
        if let Some(m) = upstream.claims.get("mission_s256") {
            params.insert("mission_s256".into(), m.clone());
        }
        params.insert("upstream_token".into(), up.into());
    }
    params.insert("resource".into(), input.resource.into());
    Ok(PreparedPersonTokenRequest {
        params,
        key,
        person_server: input.person_server.into(),
        resource: input.resource.into(),
        limits,
        now,
    })
}

impl PreparedPersonTokenRequest {
    /// Verify the `person_token` of a 200 body: issued by the person
    /// server for the resource, bound to the key, the requested
    /// `mission_s256`, and not outliving the agent, sub-agent or upstream
    /// token.
    pub fn check_person_token<R: JwksResolver + ?Sized>(
        &self,
        body: &Map<String, Value>,
        resolver: &R,
    ) -> Result<String> {
        let token = body
            .get("person_token")
            .and_then(Value::as_str)
            .ok_or_else(|| mismatch("response missing person_token"))?;
        let validation = TokenValidation {
            expected_type: Some(TokenType::Person),
            expected_issuer: Some(self.person_server.clone()),
            expected_audience: Some(self.resource.clone()),
            request_signing_jwk: Some(self.key.clone()),
            now: Some(self.now),
            ..TokenValidation::default()
        };
        let pt = verify_token(token, resolver, &validation)?;
        if pt.claims.get("mission_s256") != self.params.get("mission_s256") {
            return Err(mismatch("person token mission mismatch"));
        }
        if self.limits.iter().any(|l| exp(&pt) > *l) {
            return Err(mismatch("person token outlives a dependency"));
        }
        Ok(token.to_owned())
    }
}
