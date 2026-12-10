//! Sub-agent and upstream token bindings (draft-hardt-oauth-aauth-protocol-11
//! delegation).

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::molecules::jwk::JwksResolver;
use crate::organisms::jws::decode_unverified;
use crate::templates::tokens::{
    RevocationChecker, TokenType, TokenValidation, VerifiedToken, verify_token, verify_token_with,
};

fn agent_validation(now: i64) -> TokenValidation {
    TokenValidation {
        expected_type: Some(TokenType::Agent),
        now: Some(now),
        ..TokenValidation::default()
    }
}

fn thumbprint(token: &VerifiedToken) -> Result<String> {
    token
        .confirmation_key
        .as_ref()
        .ok_or_else(|| Error::new(ErrorCode::InvalidJwt, "missing cnf.jwk"))?
        .thumbprint()
}

/// Verify a sub-agent token against its parent agent token: one level only
/// (the parent has no `parent_agent`), `parent_agent` names the parent,
/// the same agent server issued both, and the sub-agent has its own key.
/// Binding errors are `invalid_subagent_token`.
pub fn verify_subagent_token<R: JwksResolver + ?Sized>(
    parent_token: &str,
    subagent_token: &str,
    resolver: &R,
    now: i64,
) -> Result<VerifiedToken> {
    let parent = verify_token(parent_token, resolver, &agent_validation(now))?;
    let child = verify_token(subagent_token, resolver, &agent_validation(now))?;
    let bad = |m: &str| Err(Error::new(ErrorCode::InvalidSubagentToken, m));
    if parent.claims.contains_key("parent_agent")
        || child.claim_str("parent_agent") != parent.subject()
        || child.issuer() != parent.issuer()
    {
        return bad("invalid single-level parent or issuer binding");
    }
    if thumbprint(&child)? == thumbprint(&parent)? {
        return bad("a sub-agent needs its own signing key");
    }
    Ok(child)
}

/// The role of the server that receives an upstream token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientRole {
    /// A person server.
    PersonServer,
    /// An access server.
    AccessServer,
}

/// What [`verify_upstream_token`] checks.
#[derive(Default)]
pub struct UpstreamValidation<'a> {
    /// The person server the upstream token must belong to.
    pub person_server: &'a str,
    /// Access servers the person server federates with (role `PersonServer`).
    pub trusted_access_servers: &'a [&'a str],
    /// The receiving role; `None` means person server.
    pub recipient_role: Option<RecipientRole>,
    /// Revocation check for the upstream token.
    pub revocation: Option<&'a dyn RevocationChecker>,
    /// Verification time.
    pub now: i64,
}

fn upstream_code(code: ErrorCode) -> ErrorCode {
    match code {
        ErrorCode::ExpiredJwt => ErrorCode::ExpiredUpstreamToken,
        ErrorCode::RevokedJwt => ErrorCode::RevokedUpstreamToken,
        _ => ErrorCode::InvalidUpstreamToken,
    }
}

/// Verify an upstream person or auth token that an intermediary (a
/// resource acting as an agent) forwards. Its `aud` must be the
/// intermediary's agent server, its person server must be
/// `person_server`, and a person server only accepts auth tokens it or a
/// trusted access server issued. Errors use the `*_upstream_token` codes.
pub fn verify_upstream_token<R: JwksResolver + ?Sized>(
    token: &str,
    intermediary_agent_token: &str,
    resolver: &R,
    v: &UpstreamValidation<'_>,
) -> Result<VerifiedToken> {
    let bad = |m: &str| Error::new(ErrorCode::InvalidUpstreamToken, m);
    let typ = decode_unverified(token)
        .map_err(|e| bad(&e.to_string()))?
        .typ()
        .and_then(TokenType::from_typ);
    if !matches!(typ, Some(TokenType::Person | TokenType::Auth)) {
        return Err(bad("expected a person or auth upstream token"));
    }
    let intermediary = verify_token(intermediary_agent_token, resolver, &agent_validation(v.now))?;
    let validation = TokenValidation {
        expected_audience: intermediary.issuer().map(String::from),
        now: Some(v.now),
        ..TokenValidation::default()
    };
    let upstream = verify_token_with(token, resolver, &validation, v.revocation)
        .map_err(|e| Error::new(upstream_code(e.code()), e.to_string()))?;
    let ps = if upstream.token_type == TokenType::Person {
        upstream.issuer()
    } else {
        upstream.claim_str("ps")
    };
    if ps != Some(v.person_server) {
        return Err(bad("upstream PS mismatch"));
    }
    let role = v.recipient_role.unwrap_or(RecipientRole::PersonServer);
    if role == RecipientRole::PersonServer
        && upstream.token_type == TokenType::Auth
        && !upstream
            .issuer()
            .is_some_and(|i| i == v.person_server || v.trusted_access_servers.contains(&i))
    {
        return Err(bad("upstream issuer was not federated by this PS"));
    }
    Ok(upstream)
}
