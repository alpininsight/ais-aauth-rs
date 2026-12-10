//! Token revocation (draft-hardt-oauth-aauth-protocol-11): signed
//! revocation requests, an issuer-scoped store with cascades, and a
//! sans-I/O request handler.
//!
//! The in-memory [`RevocationStore`] suits tests and a single process.
//! Multi-worker deployments must keep these records in shared durable
//! storage and implement [`RevocationChecker`] on top of it.

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::identifiers::is_server_identifier;
use crate::atoms::json::parse_object;
use crate::atoms::time::unix_now;
use crate::molecules::error_body::ErrorBody;
use crate::molecules::jwk::JwksResolver;
use crate::molecules::keys::SigningKey;
use crate::molecules::request::HttpRequest;
use crate::molecules::response::HttpResponse;
use crate::molecules::signature_input::parse_signature_input;
use crate::molecules::signature_key::{
    SignatureKeyScheme, build_jwks_uri_signature_key, parse_signature_key,
};
use crate::organisms::challenge::error_response;
use crate::organisms::http_signature::{DEFAULT_LABEL, SignOptions, VerifyOptions, sign_request};
use crate::organisms::key_resolution::{AcceptedSchemes, verify_signed_request};
use crate::templates::tokens::RevocationChecker;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Default upper bound for an accepted revocation `exp`: now + one day.
pub const DEFAULT_MAX_REVOCATION_LIFETIME: i64 = 86_400;

/// The components a revocation request signature must cover.
pub const REVOCATION_COMPONENTS: [&str; 6] = [
    "@method",
    "@authority",
    "@path",
    "signature-key",
    "content-digest",
    "content-type",
];

const METADATA_DOCUMENTS: [&str; 4] = [
    "aauth-agent.json",
    "aauth-person.json",
    "aauth-access.json",
    "aauth-resource.json",
];

fn invalid_request(message: &str) -> Error {
    Error::new(ErrorCode::InvalidRequest, message)
}

/// The body `{"jti", "exp"}`; `jti` must be non-empty.
pub fn revocation_body(jti: &str, exp: i64) -> Result<Value> {
    if jti.is_empty() {
        return Err(invalid_request("revocation requires a non-empty jti"));
    }
    Ok(json!({ "jti": jti, "exp": exp }))
}

/// A signed revocation `POST` from server `issuer` (Signature-Key scheme
/// `jwks_uri` with `dwk`), covering `content-digest` and `content-type`.
#[allow(clippy::too_many_arguments)]
pub fn sign_revocation_request(
    endpoint: &str,
    jti: &str,
    exp: i64,
    key: &SigningKey,
    issuer: &str,
    kid: &str,
    dwk: &str,
    now: i64,
) -> Result<HttpRequest> {
    if !is_server_identifier(issuer) {
        return Err(invalid_request("issuer is not a server identifier"));
    }
    let body = serde_json::to_vec(&revocation_body(jti, exp)?)
        .map_err(|_| invalid_request("revocation body"))?;
    let mut request = HttpRequest::new("POST", endpoint)
        .with_header("Content-Type", "application/json")
        .with_body(body);
    let signature_key = build_jwks_uri_signature_key(DEFAULT_LABEL, issuer, dwk, kid);
    let options = SignOptions::new(now)
        .with_additional_component("content-digest")
        .with_additional_component("content-type");
    sign_request(&mut request, key, &signature_key, &options)?;
    Ok(request)
}

/// The answer to a revocation request.
#[derive(Debug, Clone, PartialEq)]
pub enum RevocationReply {
    /// Done: `{}` for success, `{"error": "revocation_unsupported"}` or
    /// `{"error": "revocation_unavailable"}`, or the access server report
    /// with `downstream`.
    Done(Map<String, Value>),
    /// `202`: poll `location` (a URL on the same origin) until it answers.
    Pending {
        /// The `Location` header, resolved against the endpoint.
        location: String,
    },
}

fn outcome(error: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("error".into(), error.into());
    m
}

fn valid_downstream(value: &Value) -> bool {
    value.as_array().is_some_and(|items| {
        items.iter().all(|x| {
            x.get("recipient").is_some_and(Value::is_string)
                && x.get("error").is_none_or(|e| {
                    matches!(
                        e.as_str(),
                        Some("revocation_unsupported" | "revocation_unavailable")
                    )
                })
        })
    })
}

/// Interpret the response to a revocation request sent to `endpoint`.
/// Anything unexpected is `revocation_unavailable`; `403` with
/// `unsupported_iss` is `revocation_unsupported`.
pub fn interpret_revocation_response(endpoint: &str, response: &HttpResponse) -> RevocationReply {
    let unavailable = || RevocationReply::Done(outcome("revocation_unavailable"));
    match response.status {
        202 => match response
            .header("location")
            .and_then(|l| crate::atoms::url::resolve_same_origin(endpoint, &l))
        {
            Some(location) => RevocationReply::Pending { location },
            None => unavailable(),
        },
        403 if response.json_object().get("error").and_then(Value::as_str)
            == Some("unsupported_iss") =>
        {
            RevocationReply::Done(outcome("revocation_unsupported"))
        }
        200 if response.body.is_empty() => RevocationReply::Done(Map::new()),
        200 => {
            let json = response.header("content-type").is_some_and(|c| {
                c.split(';')
                    .next()
                    .is_some_and(|t| t.trim() == "application/json")
            });
            match parse_object(&response.body) {
                Some(data) if json && data.get("downstream").is_none_or(valid_downstream) => {
                    RevocationReply::Done(data)
                }
                _ => unavailable(),
            }
        }
        _ => unavailable(),
    }
}

/// A token this server issued, for cascades.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedToken {
    /// `iss`.
    pub issuer: String,
    /// `jti`.
    pub jti: String,
    /// `exp`.
    pub exp: i64,
    /// Servers to notify when this token is revoked.
    pub recipients: Vec<String>,
    /// `(iss, jti)` of the tokens it depends on.
    pub dependencies: Vec<(String, String)>,
    /// `(iss, sub)` of the agent it was issued to.
    pub agent_identity: Option<(String, String)>,
    /// `mission_s256`.
    pub mission_s256: Option<String>,
    outcomes: BTreeMap<String, Map<String, Value>>,
}

impl IssuedToken {
    /// A record from token claims (`iss`, `jti`, `exp`, `mission_s256`).
    pub fn from_claims(
        claims: &Map<String, Value>,
        recipients: &[&str],
        dependencies: &[(&str, &str)],
        agent_identity: Option<(&str, &str)>,
    ) -> Result<Self> {
        let s = |n: &str| claims.get(n).and_then(Value::as_str).map(String::from);
        let (Some(issuer), Some(jti), Some(exp)) = (
            s("iss"),
            s("jti"),
            claims.get("exp").and_then(Value::as_i64),
        ) else {
            return Err(invalid_request("issued token needs iss, jti and exp"));
        };
        Ok(Self {
            issuer,
            jti,
            exp,
            recipients: recipients.iter().map(|r| (*r).to_owned()).collect(),
            dependencies: dependencies
                .iter()
                .map(|(i, j)| ((*i).to_owned(), (*j).to_owned()))
                .collect(),
            agent_identity: agent_identity.map(|(i, s)| (i.to_owned(), s.to_owned())),
            mission_s256: s("mission_s256"),
            outcomes: BTreeMap::new(),
        })
    }
}

type Key = (String, String);

/// Revocation state keyed by `(iss, jti)`.
#[derive(Debug)]
pub struct RevocationStore {
    revoked: BTreeMap<Key, i64>,
    issued: BTreeMap<Key, IssuedToken>,
    agents: BTreeMap<Key, (String, String, i64)>,
    clock: fn() -> i64,
}

impl Default for RevocationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationStore {
    /// An empty store with the system clock.
    pub fn new() -> Self {
        Self {
            revoked: BTreeMap::new(),
            issued: BTreeMap::new(),
            agents: BTreeMap::new(),
            clock: unix_now,
        }
    }

    /// Use another clock (for tests).
    pub fn with_clock(mut self, clock: fn() -> i64) -> Self {
        self.clock = clock;
        self
    }

    /// Record a revocation until `exp` (the later `exp` wins).
    pub fn record(&mut self, issuer: &str, jti: &str, exp: i64) -> Result<()> {
        if !is_server_identifier(issuer) {
            return Err(invalid_request("issuer is not a server identifier"));
        }
        revocation_body(jti, exp)?;
        let entry = self
            .revoked
            .entry((issuer.into(), jti.into()))
            .or_insert(exp);
        *entry = (*entry).max(exp);
        Ok(())
    }

    /// Remember a verified agent token (for cascades at a person server).
    pub fn record_agent(&mut self, claims: &Map<String, Value>) -> Result<()> {
        let s = |n: &str| claims.get(n).and_then(Value::as_str).map(String::from);
        let (Some(iss), Some(jti), Some(sub), Some(exp)) = (
            s("iss"),
            s("jti"),
            s("sub"),
            claims.get("exp").and_then(Value::as_i64),
        ) else {
            return Err(invalid_request("agent token needs iss, jti, sub and exp"));
        };
        self.agents.insert((iss.clone(), jti), (iss, sub, exp));
        Ok(())
    }

    /// Remember a token this server issued.
    pub fn record_issued(&mut self, token: IssuedToken) {
        self.issued
            .insert((token.issuer.clone(), token.jti.clone()), token);
    }

    /// Drop expired records.
    pub fn purge(&mut self) {
        let now = (self.clock)();
        self.revoked.retain(|_, exp| *exp >= now);
        self.issued.retain(|_, t| t.exp > now);
        self.agents.retain(|_, a| a.2 > now);
    }
}

impl RevocationChecker for RevocationStore {
    fn is_revoked(&self, issuer: &str, jti: &str) -> bool {
        self.revoked
            .get(&(issuer.to_owned(), jti.to_owned()))
            .is_some_and(|exp| *exp >= (self.clock)())
    }
}

/// The role of the server handling revocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationRole {
    /// A person server: also revokes what it issued to a revoked agent.
    PersonServer,
    /// An access server: reports `downstream` outcomes.
    AccessServer,
    /// A resource.
    Resource,
}

/// Receives revocations, records them before notifying anyone, and
/// cascades to the tokens that depend on them.
///
/// `send(recipient, jti, exp)` is the caller's transport (for example
/// [`sign_revocation_request`] plus [`interpret_revocation_response`]); it
/// returns the outcome map. The manager does no I/O itself.
#[derive(Debug)]
pub struct RevocationManager {
    issuer: String,
    role: RevocationRole,
    store: RevocationStore,
    allowed_issuers: BTreeSet<String>,
    max_lifetime: i64,
}

fn normalise_outcome(outcome: Map<String, Value>) -> Map<String, Value> {
    match outcome.get("error") {
        None => outcome,
        Some(e)
            if matches!(
                e.as_str(),
                Some("revocation_unsupported" | "revocation_unavailable")
            ) =>
        {
            outcome
        }
        Some(_) => self::outcome("revocation_unavailable"),
    }
}

impl RevocationManager {
    /// A manager for server `issuer` accepting revocations from `allowed_issuers`.
    pub fn new<I, S>(
        issuer: &str,
        role: RevocationRole,
        store: RevocationStore,
        allowed_issuers: I,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if !is_server_identifier(issuer) {
            return Err(invalid_request("issuer is not a server identifier"));
        }
        Ok(Self {
            issuer: issuer.into(),
            role,
            store,
            allowed_issuers: allowed_issuers.into_iter().map(Into::into).collect(),
            max_lifetime: DEFAULT_MAX_REVOCATION_LIFETIME,
        })
    }

    /// Set the maximum accepted `exp - now`.
    pub fn with_max_lifetime(mut self, seconds: i64) -> Self {
        self.max_lifetime = seconds;
        self
    }

    /// This server's identifier.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The store (also a [`RevocationChecker`]).
    pub fn store(&self) -> &RevocationStore {
        &self.store
    }

    /// The store, mutable, for `record_issued` and `record_agent`.
    pub fn store_mut(&mut self) -> &mut RevocationStore {
        &mut self.store
    }

    /// Revoke `(issuer, jti)` and cascade. Returns `{}` or, for an access
    /// server with notifications, `{"downstream": [...]}`. Errors:
    /// `unsupported_iss` for issuers not allowed, `invalid_request` for an
    /// `exp` beyond the maximum lifetime.
    pub fn revoke(
        &mut self,
        issuer: &str,
        jti: &str,
        exp: i64,
        send: &mut dyn FnMut(&str, &str, i64) -> Map<String, Value>,
    ) -> Result<Map<String, Value>> {
        revocation_body(jti, exp)?;
        if !self.allowed_issuers.contains(issuer) {
            return Err(Error::new(
                ErrorCode::UnsupportedIss,
                "revocations from this issuer are not accepted",
            ));
        }
        let now = (self.store.clock)();
        if exp > now + self.max_lifetime {
            return Err(invalid_request(
                "revocation exp exceeds the accepted lifetime",
            ));
        }
        self.store.record(issuer, jti, exp)?;
        let root: Key = (issuer.into(), jti.into());
        let agent = if self.role == RevocationRole::PersonServer {
            self.store
                .agents
                .get(&root)
                .map(|a| (a.0.clone(), a.1.clone()))
        } else {
            None
        };
        let mut queue = VecDeque::from([root.clone()]);
        let mut scheduled = BTreeSet::from([root]);
        let mut report: Vec<Value> = Vec::new();
        while let Some(key) = queue.pop_front() {
            let children: Vec<Key> = self
                .store
                .issued
                .iter()
                .filter(|(k, node)| {
                    node.exp > now
                        && !scheduled.contains(*k)
                        && (node.dependencies.contains(&key)
                            || agent.is_some() && node.agent_identity == agent)
                })
                .map(|(k, _)| k.clone())
                .collect();
            for child in children {
                let exp = self.store.issued[&child].exp;
                self.store.record(&child.0, &child.1, exp)?;
                scheduled.insert(child.clone());
                queue.push_back(child.clone());
                let node = self.store.issued.get_mut(&child).expect("present");
                for recipient in node.recipients.clone() {
                    if node.outcomes.get(&recipient).is_some_and(Map::is_empty) {
                        report.push(json!({ "recipient": recipient }));
                        continue;
                    }
                    let result = normalise_outcome(send(&recipient, &node.jti, node.exp));
                    let mut entry = Map::new();
                    entry.insert("recipient".into(), recipient.clone().into());
                    if let Some(e) = result.get("error") {
                        entry.insert("error".into(), e.clone());
                    }
                    report.push(Value::Object(entry));
                    node.outcomes.insert(recipient, result);
                }
            }
        }
        let mut result = Map::new();
        if self.role == RevocationRole::AccessServer && !report.is_empty() {
            result.insert("downstream".into(), Value::Array(report));
        }
        Ok(result)
    }

    /// Handle a revocation request: a `POST` signed by a server with the
    /// `jwks_uri` scheme covering [`REVOCATION_COMPONENTS`], a JSON body
    /// of exactly `{jti, exp}`. Answers `401` with `Signature-Error` for
    /// signature problems, `403` for `unsupported_iss`, `400` for other
    /// errors, and `200` (with the report as JSON when there is one).
    pub fn handle_request<R: JwksResolver + ?Sized>(
        &mut self,
        request: &HttpRequest,
        resolver: &R,
        now: i64,
        send: &mut dyn FnMut(&str, &str, i64) -> Map<String, Value>,
    ) -> HttpResponse {
        let issuer = match Self::check_signature(request, resolver, now) {
            Ok(issuer) => issuer,
            Err(e) => return error_response(&e, Some(&REVOCATION_COMPONENTS)),
        };
        let result =
            Self::parse_body(request).and_then(|(jti, exp)| self.revoke(&issuer, &jti, exp, send));
        match result {
            Ok(report) if report.is_empty() => HttpResponse::new(200),
            Ok(report) => HttpResponse::new(200).with_json(&Value::Object(report)),
            Err(e) => {
                let status = if e.code() == ErrorCode::UnsupportedIss {
                    403
                } else {
                    400
                };
                let body = ErrorBody::from_error(&e, true).to_value();
                HttpResponse::new(status)
                    .with_header("Content-Type", "application/problem+json")
                    .with_body(serde_json::to_vec(&body).unwrap_or_default())
            }
        }
    }

    fn check_signature<R: JwksResolver + ?Sized>(
        request: &HttpRequest,
        resolver: &R,
        now: i64,
    ) -> Result<String> {
        let unsupported = || {
            Error::new(
                ErrorCode::UnsupportedScheme,
                "revocations require a signed server POST",
            )
        };
        let input = request.header("signature-input").unwrap_or_default();
        let label = parse_signature_input(&input, None)?.label().to_owned();
        let member =
            parse_signature_key(&request.header("signature-key").unwrap_or_default(), &label)?;
        if !request.method.eq_ignore_ascii_case("POST") {
            return Err(unsupported());
        }
        let SignatureKeyScheme::JwksUri { id, dwk, .. } = member.parse_scheme()? else {
            return Err(unsupported());
        };
        if !is_server_identifier(&id) {
            return Err(Error::new(
                ErrorCode::InvalidKey,
                "invalid server identifier",
            ));
        }
        if !METADATA_DOCUMENTS.contains(&dwk.as_str()) {
            return Err(Error::new(
                ErrorCode::InvalidKey,
                "invalid server metadata document",
            ));
        }
        let mut options = VerifyOptions::at(now)
            .with_body_coverage()
            .with_label(&label);
        options.required_components = REVOCATION_COMPONENTS.map(String::from).to_vec();
        verify_signed_request(
            request,
            resolver,
            &AcceptedSchemes::only(&["jwks_uri"]),
            &options,
        )?;
        Ok(id)
    }

    fn parse_body(request: &HttpRequest) -> Result<(String, i64)> {
        let json = request.header("content-type").is_some_and(|c| {
            c.split(';')
                .next()
                .is_some_and(|t| t.trim() == "application/json")
        });
        if !json {
            return Err(invalid_request("expected application/json"));
        }
        let body = request
            .body
            .as_deref()
            .and_then(parse_object)
            .ok_or_else(|| invalid_request("malformed JSON"))?;
        let jti = body.get("jti").and_then(Value::as_str);
        let exp = body.get("exp").and_then(Value::as_i64);
        match (jti, exp) {
            (Some(jti), Some(exp)) if body.len() == 2 => Ok((jti.to_owned(), exp)),
            _ => Err(invalid_request("expected exactly jti and exp")),
        }
    }
}
