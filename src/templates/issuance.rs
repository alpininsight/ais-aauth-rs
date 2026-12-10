//! Typed issuance of auth, person and resource tokens with the expiry
//! bounds of draft-hardt-oauth-aauth-protocol-11 (a token never outlives
//! the tokens and mission it depends on, and lives at most one hour).

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::identifiers::is_server_identifier;
use crate::molecules::jwk::{Jwk, JwksResolver};
use crate::molecules::keys::{SigningKey, validate_jwk};
use crate::organisms::jws::decode_unverified;
use crate::templates::tokens::{
    RevocationChecker, TokenBuilder, TokenType, TokenValidation, VerifiedToken, bounded_exp,
    verify_token_with,
};
use serde_json::Value;

/// Default lifetime of resource tokens in seconds.
pub const DEFAULT_RESOURCE_TOKEN_LIFETIME: i64 = 300;

fn invalid(message: &str) -> Error {
    Error::new(ErrorCode::InvalidRequest, message)
}

fn jti_or_new(jti: Option<&str>) -> Result<String> {
    if let Some(j) = jti {
        if j.is_empty() {
            return Err(invalid("jti must not be empty"));
        }
        return Ok(j.to_owned());
    }
    #[cfg(feature = "getrandom")]
    {
        crate::templates::tokens::new_jti()
    }
    #[cfg(not(feature = "getrandom"))]
    {
        Err(invalid("jti is required without the getrandom feature"))
    }
}

fn check_server(value: &str, what: &str) -> Result<()> {
    if is_server_identifier(value) {
        Ok(())
    } else {
        Err(invalid(&format!("{what} is not a server identifier")))
    }
}

/// Input for [`create_auth_token`].
#[derive(Debug, Clone)]
pub struct AuthTokenParams<'a> {
    /// The issuing person server or access server.
    pub issuer: &'a str,
    /// The resource the token is for.
    pub audience: &'a str,
    /// The person server (`ps`); equals `issuer` for `aauth-person.json`.
    pub person_server: &'a str,
    /// The directed subject.
    pub subject: &'a str,
    /// The agent key (`cnf.jwk`).
    pub confirmation_key: &'a Jwk,
    /// Expiry of the verified agent token (required).
    pub agent_exp: i64,
    /// Expiry of the verified presented token (required).
    pub presented_exp: i64,
    /// `aauth-person.json` or `aauth-access.json`.
    pub dwk: &'a str,
    /// Issuance time.
    pub now: i64,
    /// Requested expiry.
    pub exp: Option<i64>,
    /// `scope`.
    pub scope: Option<&'a str>,
    /// `mission_s256`; a person server must then give `mission_exp`.
    pub mission_s256: Option<&'a str>,
    /// Expiry of the mission.
    pub mission_exp: Option<i64>,
    /// Expiry of an upstream token.
    pub upstream_exp: Option<i64>,
    /// `tenant`.
    pub tenant: Option<&'a str>,
    /// `account`.
    pub account: Option<&'a str>,
    /// `jti`; random when `None` (feature `getrandom`).
    pub jti: Option<&'a str>,
}

impl<'a> AuthTokenParams<'a> {
    /// The required members; everything else empty, `dwk` `aauth-access.json`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        issuer: &'a str,
        audience: &'a str,
        person_server: &'a str,
        subject: &'a str,
        confirmation_key: &'a Jwk,
        agent_exp: i64,
        presented_exp: i64,
        now: i64,
    ) -> Self {
        Self {
            issuer,
            audience,
            person_server,
            subject,
            confirmation_key,
            agent_exp,
            presented_exp,
            dwk: "aauth-access.json",
            now,
            exp: None,
            scope: None,
            mission_s256: None,
            mission_exp: None,
            upstream_exp: None,
            tenant: None,
            account: None,
            jti: None,
        }
    }
}

/// Issue an auth token (`aa-auth+jwt`).
pub fn create_auth_token(
    params: &AuthTokenParams<'_>,
    key: &SigningKey,
    kid: &str,
) -> Result<String> {
    let p = params;
    check_server(p.audience, "aud")?;
    check_server(p.person_server, "ps")?;
    validate_jwk(p.confirmation_key, None)?;
    if p.subject.is_empty() {
        return Err(invalid("auth token requires a directed sub"));
    }
    if !matches!(p.dwk, "aauth-person.json" | "aauth-access.json")
        || (p.dwk == "aauth-person.json" && p.issuer != p.person_server)
    {
        return Err(invalid("invalid issuer or dwk for auth token"));
    }
    if p.mission_s256.is_some() && p.dwk == "aauth-person.json" && p.mission_exp.is_none() {
        return Err(invalid("a person server must give the mission expiry"));
    }
    let exp = bounded_exp(
        p.now,
        p.exp,
        &[
            Some(p.agent_exp),
            Some(p.presented_exp),
            p.upstream_exp,
            p.mission_exp,
        ],
    )?;
    let mut b = TokenBuilder::new(TokenType::Auth, p.issuer, p.dwk)
        .audience(p.audience)
        .claim("ps", p.person_server.into())
        .subject(p.subject)
        .confirmation_key(p.confirmation_key)
        .jti(&jti_or_new(p.jti)?)
        .lifetime(p.now, exp);
    for (name, value) in [
        ("scope", p.scope),
        ("mission_s256", p.mission_s256),
        ("tenant", p.tenant),
        ("account", p.account),
    ] {
        if let Some(v) = value {
            b = b.claim(name, v.into());
        }
    }
    b.sign(key, kid)
}

/// Input for [`create_person_token`].
#[derive(Debug, Clone)]
pub struct PersonTokenParams<'a> {
    /// The issuing person server.
    pub issuer: &'a str,
    /// The resource the token is for.
    pub audience: &'a str,
    /// The directed subject.
    pub subject: &'a str,
    /// The agent key (`cnf.jwk`).
    pub confirmation_key: &'a Jwk,
    /// Expiry of the verified agent token (required).
    pub agent_exp: i64,
    /// Issuance time.
    pub now: i64,
    /// Requested expiry.
    pub exp: Option<i64>,
    /// `mission_s256`; then `mission_exp` is required.
    pub mission_s256: Option<&'a str>,
    /// Expiry of the mission.
    pub mission_exp: Option<i64>,
    /// Expiry of an upstream token.
    pub upstream_exp: Option<i64>,
    /// `tenant`.
    pub tenant: Option<&'a str>,
    /// `jti`; random when `None` (feature `getrandom`).
    pub jti: Option<&'a str>,
}

impl<'a> PersonTokenParams<'a> {
    /// The required members; everything else empty.
    pub fn new(
        issuer: &'a str,
        audience: &'a str,
        subject: &'a str,
        confirmation_key: &'a Jwk,
        agent_exp: i64,
        now: i64,
    ) -> Self {
        Self {
            issuer,
            audience,
            subject,
            confirmation_key,
            agent_exp,
            now,
            exp: None,
            mission_s256: None,
            mission_exp: None,
            upstream_exp: None,
            tenant: None,
            jti: None,
        }
    }
}

/// Issue a person token (`aa-person+jwt`). Person tokens never carry
/// `scope` or `account`.
pub fn create_person_token(
    params: &PersonTokenParams<'_>,
    key: &SigningKey,
    kid: &str,
) -> Result<String> {
    let p = params;
    check_server(p.audience, "aud")?;
    validate_jwk(p.confirmation_key, None)?;
    if p.subject.is_empty() {
        return Err(invalid("person token requires a directed sub"));
    }
    if p.mission_s256.is_some() && p.mission_exp.is_none() {
        return Err(invalid("the mission expiry is required"));
    }
    let exp = bounded_exp(
        p.now,
        p.exp,
        &[Some(p.agent_exp), p.mission_exp, p.upstream_exp],
    )?;
    let mut b = TokenBuilder::person(p.issuer)
        .audience(p.audience)
        .subject(p.subject)
        .confirmation_key(p.confirmation_key)
        .jti(&jti_or_new(p.jti)?)
        .lifetime(p.now, exp);
    if let Some(m) = p.mission_s256 {
        b = b.claim("mission_s256", m.into());
    }
    if let Some(t) = p.tenant {
        b = b.claim("tenant", t.into());
    }
    b.sign(key, kid)
}

fn presented_code(code: ErrorCode) -> ErrorCode {
    match code {
        ErrorCode::ExpiredJwt => ErrorCode::ExpiredPresentedToken,
        ErrorCode::RevokedJwt => ErrorCode::RevokedPresentedToken,
        _ => ErrorCode::InvalidPresentedToken,
    }
}

/// Verify the person or auth token an agent presented to `resource` and
/// bound to `agent_jkt`. Returns the token and its person server (`iss`
/// for person tokens, `ps` for auth tokens). Errors use the
/// `*_presented_token` codes.
pub fn verify_presented_token<R: JwksResolver + ?Sized>(
    token: &str,
    resolver: &R,
    resource: &str,
    agent_jkt: &str,
    now: i64,
    revocation: Option<&dyn RevocationChecker>,
) -> Result<(VerifiedToken, String)> {
    let wrap = |e: Error| Error::new(presented_code(e.code()), e.to_string());
    let typ = decode_unverified(token)
        .map_err(wrap)?
        .typ()
        .and_then(TokenType::from_typ);
    if !matches!(typ, Some(TokenType::Person | TokenType::Auth)) {
        return Err(Error::new(
            ErrorCode::InvalidPresentedToken,
            "expected a person or auth presented token",
        ));
    }
    let validation = TokenValidation {
        expected_audience: Some(resource.into()),
        now: Some(now),
        ..TokenValidation::default()
    };
    let verified = verify_token_with(token, resolver, &validation, revocation).map_err(wrap)?;
    let jkt = verified
        .confirmation_key
        .as_ref()
        .map(Jwk::thumbprint)
        .transpose()?;
    if jkt.as_deref() != Some(agent_jkt) {
        return Err(Error::new(
            ErrorCode::InvalidPresentedToken,
            "presented confirmation key mismatch",
        ));
    }
    let ps = if verified.token_type == TokenType::Person {
        verified.issuer()
    } else {
        verified.claim_str("ps")
    }
    .unwrap_or_default()
    .to_owned();
    Ok((verified, ps))
}

/// Input for [`create_resource_token`].
#[derive(Debug, Clone)]
pub struct ResourceTokenParams<'a> {
    /// The resource (issuer).
    pub issuer: &'a str,
    /// The person server or access server the agent takes the token to.
    pub audience: &'a str,
    /// The agent key thumbprint.
    pub agent_jkt: &'a str,
    /// The person or auth token the agent presented.
    pub presented_token: &'a str,
    /// Issuance time.
    pub now: i64,
    /// Expiry; default `now + 300`.
    pub exp: Option<i64>,
    /// `scope`.
    pub scope: Option<&'a str>,
    /// `account`.
    pub account: Option<&'a str>,
    /// `login_hint`.
    pub login_hint: Option<&'a str>,
    /// `interaction`.
    pub interaction: Option<Value>,
    /// `jti`; random when `None` (feature `getrandom`).
    pub jti: Option<&'a str>,
}

impl<'a> ResourceTokenParams<'a> {
    /// The required members; everything else empty.
    pub fn new(
        issuer: &'a str,
        audience: &'a str,
        agent_jkt: &'a str,
        presented_token: &'a str,
        now: i64,
    ) -> Self {
        Self {
            issuer,
            audience,
            agent_jkt,
            presented_token,
            now,
            exp: None,
            scope: None,
            account: None,
            login_hint: None,
            interaction: None,
            jti: None,
        }
    }
}

/// Issue a resource token (`aa-resource+jwt`) bound to the verified
/// presented token: `ps`, `sub` and `presented_jti` come from it, and
/// `mission_s256` and `tenant` are copied.
pub fn create_resource_token<R: JwksResolver + ?Sized>(
    params: &ResourceTokenParams<'_>,
    resolver: &R,
    revocation: Option<&dyn RevocationChecker>,
    key: &SigningKey,
    kid: &str,
) -> Result<String> {
    let p = params;
    check_server(p.audience, "aud")?;
    let (presented, ps) = verify_presented_token(
        p.presented_token,
        resolver,
        p.issuer,
        p.agent_jkt,
        p.now,
        revocation,
    )?;
    let exp = p.exp.unwrap_or(p.now + DEFAULT_RESOURCE_TOKEN_LIFETIME);
    if exp <= p.now {
        return Err(invalid("invalid resource token expiration"));
    }
    let mut b = TokenBuilder::new(TokenType::Resource, p.issuer, "aauth-resource.json")
        .audience(p.audience)
        .claim("ps", ps.into())
        .subject(presented.subject().unwrap_or_default())
        .claim("presented_jti", presented.jti().unwrap_or_default().into())
        .claim("agent_jkt", p.agent_jkt.into())
        .jti(&jti_or_new(p.jti)?)
        .lifetime(p.now, exp);
    for name in ["mission_s256", "tenant"] {
        if let Some(v) = presented.claims.get(name) {
            b = b.claim(name, v.clone());
        }
    }
    for (name, value) in [
        ("scope", p.scope),
        ("account", p.account),
        ("login_hint", p.login_hint),
    ] {
        if let Some(v) = value {
            b = b.claim(name, v.into());
        }
    }
    if let Some(i) = &p.interaction {
        b = b.claim("interaction", i.clone());
    }
    b.sign(key, kid)
}

/// Answers whether a mission is still active.
pub trait MissionChecker {
    /// Whether the mission with this hash is active.
    fn is_active(&self, mission_s256: &str) -> bool;
}

impl<F> MissionChecker for F
where
    F: Fn(&str) -> bool,
{
    fn is_active(&self, mission_s256: &str) -> bool {
        self(mission_s256)
    }
}

/// What [`verify_resource_token`] checks.
#[derive(Default)]
pub struct ResourceTokenValidation<'a> {
    /// Required `aud` (the verifying person or access server).
    pub expected_audience: Option<&'a str>,
    /// Required `iss` (the resource).
    pub expected_issuer: Option<&'a str>,
    /// Required `ps`.
    pub expected_person_server: Option<&'a str>,
    /// Required `agent_jkt` (thumbprint of the key that signed the request).
    pub expected_agent_jkt: Option<&'a str>,
    /// Revocation check for both tokens.
    pub revocation: Option<&'a dyn RevocationChecker>,
    /// Mission check; required for a token with `mission_s256` when
    /// `expected_audience` equals `expected_person_server` (the person
    /// server verifies, or neither is set); `mission_terminated` otherwise.
    pub mission: Option<&'a dyn MissionChecker>,
    /// Verification time.
    pub now: i64,
}

fn resource_code(code: ErrorCode) -> ErrorCode {
    match code {
        ErrorCode::ExpiredJwt => ErrorCode::ExpiredResourceToken,
        ErrorCode::RevokedJwt => ErrorCode::RevokedResourceToken,
        _ => ErrorCode::InvalidResourceToken,
    }
}

/// Verify a resource token together with the presented token it is bound
/// to. Errors use the `*_resource_token` and `*_presented_token` codes and
/// `mission_terminated`.
pub fn verify_resource_token<R: JwksResolver + ?Sized>(
    token: &str,
    presented_token: &str,
    resolver: &R,
    v: &ResourceTokenValidation<'_>,
) -> Result<VerifiedToken> {
    let validation = TokenValidation {
        expected_type: Some(TokenType::Resource),
        expected_audience: v.expected_audience.map(String::from),
        expected_issuer: v.expected_issuer.map(String::from),
        now: Some(v.now),
        ..TokenValidation::default()
    };
    let rt = verify_token_with(token, resolver, &validation, v.revocation)
        .map_err(|e| Error::new(resource_code(e.code()), e.to_string()))?;
    let bad = |m: &str| Error::new(ErrorCode::InvalidResourceToken, m);
    let agent_jkt = rt.claim_str("agent_jkt").unwrap_or_default();
    if v.expected_agent_jkt.is_some_and(|j| j != agent_jkt) {
        return Err(bad("agent_jkt mismatch"));
    }
    let (presented, ps) = verify_presented_token(
        presented_token,
        resolver,
        rt.issuer().unwrap_or_default(),
        agent_jkt,
        v.now,
        v.revocation,
    )?;
    let rt_ps = rt.claim_str("ps").unwrap_or_default();
    if v.expected_person_server.is_some_and(|p| p != rt_ps) {
        return Err(bad("PS mismatch"));
    }
    if rt_ps != ps
        || rt.subject() != presented.subject()
        || rt.claim_str("presented_jti") != presented.jti()
    {
        return Err(bad("presented token binding mismatch"));
    }
    for name in ["mission_s256", "tenant"] {
        if rt.claims.get(name) != presented.claims.get(name) {
            return Err(bad(&format!("{name} binding mismatch")));
        }
    }
    if let Some(m) = rt.claim_str("mission_s256")
        && v.expected_audience == v.expected_person_server
        && !v.mission.is_some_and(|c| c.is_active(m))
    {
        return Err(Error::new(
            ErrorCode::MissionTerminated,
            "mission is not active",
        ));
    }
    Ok(rt)
}
