//! Resource session tokens: the `AAuth-Access` response header and the
//! `Authorization: AAuth <token>` request header
//! (draft-hardt-oauth-aauth-protocol-11).

use crate::atoms::error::{Error, ErrorCode, Result};

/// The response header name.
pub const AAUTH_ACCESS: &str = "AAuth-Access";

/// True if `value` is a non-empty token68 (RFC 9110 Section 11.2).
pub fn is_token68(value: &str) -> bool {
    let body = value.trim_end_matches('=');
    !body.is_empty()
        && body
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~+/".contains(&c))
}

fn check(value: &str) -> Result<&str> {
    if is_token68(value) {
        Ok(value)
    } else {
        Err(Error::new(
            ErrorCode::InvalidRequest,
            "session token must be exactly one token68 credential",
        ))
    }
}

/// The `AAuth-Access` value for a session token (validated as token68).
pub fn build_aauth_access_header(token: &str) -> Result<String> {
    check(token).map(str::to_owned)
}

/// The `Authorization` value `AAuth <token>`.
pub fn build_authorization_aauth(token: &str) -> Result<String> {
    check(token).map(|t| format!("AAuth {t}"))
}

/// Read `Authorization: AAuth <token>`. Returns `Ok(None)` for another
/// scheme or an empty header, and `invalid_request` for an `AAuth`
/// credential that is missing or not a token68.
pub fn parse_authorization_aauth(header: &str) -> Result<Option<String>> {
    if header.is_empty() {
        return Ok(None);
    }
    let (scheme, rest) = match header.split_once(' ') {
        Some((s, r)) => (s, Some(r)),
        None => (header, None),
    };
    if !scheme.eq_ignore_ascii_case("aauth") {
        return Ok(None);
    }
    let token =
        rest.ok_or_else(|| Error::new(ErrorCode::InvalidRequest, "missing session credential"))?;
    check(token).map(|t| Some(t.to_owned()))
}
