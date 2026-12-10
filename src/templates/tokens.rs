//! AAuth tokens (draft-hardt-oauth-aauth-protocol-11): agent
//! (`aa-agent+jwt`), auth (`aa-auth+jwt`), person (`aa-person+jwt`) and
//! resource (`aa-resource+jwt`) tokens.

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::identifiers::{is_agent_identifier, is_server_identifier};
use crate::atoms::time::unix_now;
use crate::molecules::jwk::Jwk;
pub use crate::molecules::jwk::JwksResolver;
use crate::molecules::keys::{SigningKey, validate_jwk};
use crate::organisms::jws::{check_lifetime, decode_unverified, sign_jwt, verify_jwt_with_jwks};
use serde_json::{Map, Value};

/// Maximum lifetime of auth and person tokens in seconds.
pub const MAX_PERSON_TOKEN_LIFETIME: i64 = 3600;

/// Default allowance for an `iat` in the future, in seconds.
pub const DEFAULT_MAX_CLOCK_SKEW: i64 = 60;

/// Answers whether a token was revoked. Keys are `(iss, jti)`, never `jti`
/// alone.
pub trait RevocationChecker {
    /// Whether the token `jti` from `issuer` is revoked.
    fn is_revoked(&self, issuer: &str, jti: &str) -> bool;
}

impl<F> RevocationChecker for F
where
    F: Fn(&str, &str) -> bool,
{
    fn is_revoked(&self, issuer: &str, jti: &str) -> bool {
        self(issuer, jti)
    }
}

/// The expiry for a new token: the smallest of `now + 3600`, the requested
/// `exp` (default `now + 3600`) and every given bound (for example the
/// expiry of the agent token, presented token, upstream token or mission).
/// A result at or before `now` is `expired_jwt` ("dependency has expired").
pub fn bounded_exp(now: i64, exp: Option<i64>, bounds: &[Option<i64>]) -> Result<i64> {
    let ceiling = now + MAX_PERSON_TOKEN_LIFETIME;
    let result = bounds
        .iter()
        .flatten()
        .copied()
        .chain([ceiling, exp.unwrap_or(ceiling)])
        .min()
        .unwrap_or(ceiling);
    if result <= now {
        return Err(Error::new(ErrorCode::ExpiredJwt, "dependency has expired"));
    }
    Ok(result)
}

/// Whether a token should be refreshed: less than `margin` seconds (300 in
/// the references) left before `exp`. A token without a numeric `exp`
/// needs a refresh.
pub fn token_needs_refresh(claims: &Map<String, Value>, now: i64, margin: i64) -> bool {
    claims
        .get("exp")
        .and_then(Value::as_i64)
        .is_none_or(|exp| exp - now < margin)
}

/// A new random `jti` (128 bits, base64url). Feature `getrandom`.
#[cfg(feature = "getrandom")]
pub fn new_jti() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| Error::new(ErrorCode::ServerError, "random number generator failed"))?;
    Ok(crate::atoms::encoding::b64url_encode(&bytes))
}

/// The AAuth token types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenType {
    /// `aa-agent+jwt`, issued by an agent server.
    Agent,
    /// `aa-auth+jwt`, issued by a person server or an access server.
    Auth,
    /// `aa-person+jwt`, issued by a person server.
    Person,
    /// `aa-resource+jwt`, issued by a resource.
    Resource,
}

impl TokenType {
    /// The JOSE `typ` value.
    pub const fn typ(self) -> &'static str {
        match self {
            Self::Agent => "aa-agent+jwt",
            Self::Auth => "aa-auth+jwt",
            Self::Person => "aa-person+jwt",
            Self::Resource => "aa-resource+jwt",
        }
    }

    /// Parse a JOSE `typ` value.
    pub fn from_typ(typ: &str) -> Option<Self> {
        [Self::Agent, Self::Auth, Self::Person, Self::Resource]
            .into_iter()
            .find(|t| t.typ() == typ)
    }

    /// The `dwk` values allowed for this type.
    pub const fn allowed_dwk(self) -> &'static [&'static str] {
        match self {
            Self::Agent => &["aauth-agent.json"],
            Self::Auth => &["aauth-person.json", "aauth-access.json"],
            Self::Person => &["aauth-person.json"],
            Self::Resource => &["aauth-resource.json"],
        }
    }
}

/// What [`verify_token`] checks besides the token's own rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenValidation {
    /// Required token type.
    pub expected_type: Option<TokenType>,
    /// Required issuer.
    pub expected_issuer: Option<String>,
    /// Required audience (the resource or server identifier).
    pub expected_audience: Option<String>,
    /// The key that signed the request; `cnf.jwk` must have the same thumbprint.
    pub request_signing_jwk: Option<Jwk>,
    /// Clock override (Unix seconds); `None` uses the system clock.
    pub now: Option<i64>,
    /// Allowed `iat` in the future in seconds; `None` uses
    /// [`DEFAULT_MAX_CLOCK_SKEW`]. A later `iat` is `clock_skew`.
    pub max_clock_skew: Option<i64>,
}

/// A verified token.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedToken {
    /// The token type.
    pub token_type: TokenType,
    /// The protected header.
    pub header: Map<String, Value>,
    /// The claims. `aud` is normalised to a string for non-agent tokens.
    pub claims: Map<String, Value>,
    /// `cnf.jwk` for all types except resource tokens.
    pub confirmation_key: Option<Jwk>,
}

impl VerifiedToken {
    /// A string claim.
    pub fn claim_str(&self, name: &str) -> Option<&str> {
        self.claims.get(name).and_then(Value::as_str)
    }
    /// `iss`.
    pub fn issuer(&self) -> Option<&str> {
        self.claim_str("iss")
    }
    /// `sub`.
    pub fn subject(&self) -> Option<&str> {
        self.claim_str("sub")
    }
    /// `jti`.
    pub fn jti(&self) -> Option<&str> {
        self.claim_str("jti")
    }
    /// The space-separated scopes.
    pub fn scopes(&self) -> Vec<&str> {
        self.claim_str("scope")
            .map(|s| s.split_whitespace().collect())
            .unwrap_or_default()
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidJwt, message)
}

fn str_claim<'a>(claims: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    claims.get(name).and_then(Value::as_str)
}

fn non_empty(claims: &Map<String, Value>, name: &str) -> Result<()> {
    match str_claim(claims, name) {
        Some(v) if !v.is_empty() => Ok(()),
        _ => Err(invalid(format!("missing or invalid {name}"))),
    }
}

/// Read `aud` as one server identifier. RFC 7519 Section 4.1.3 allows a
/// string or an array; AAuth tokens have exactly one audience, so a string
/// or an array with exactly one string is accepted and anything else is
/// rejected, so a token for several audiences is not accepted by one of them.
pub fn single_audience(value: Option<&Value>) -> Result<String> {
    let aud = match value {
        Some(Value::String(s)) => s.as_str(),
        Some(Value::Array(items)) => match items.as_slice() {
            [Value::String(s)] => s.as_str(),
            _ => return Err(invalid("token must name exactly one audience")),
        },
        _ => return Err(invalid("missing or invalid aud")),
    };
    if !is_server_identifier(aud) {
        return Err(invalid("aud is not a server identifier"));
    }
    Ok(aud.to_owned())
}

fn check_agent_claims(claims: &Map<String, Value>) -> Result<()> {
    let sub = str_claim(claims, "sub")
        .filter(|s| is_agent_identifier(s))
        .ok_or_else(|| invalid("invalid agent identifier in sub"))?;
    non_empty(claims, "jti")?;
    if let Some(ps) = claims.get("ps")
        && !ps.as_str().is_some_and(is_server_identifier)
    {
        return Err(invalid("invalid ps server identifier"));
    }
    if let Some(parent) = claims.get("parent_agent") {
        let parent = parent
            .as_str()
            .filter(|p| is_agent_identifier(p))
            .ok_or_else(|| invalid("invalid parent_agent"))?;
        if parent == sub {
            return Err(invalid("sub-agent cannot name itself as parent"));
        }
    }
    Ok(())
}

fn check_mission_hash(value: &Value) -> Result<()> {
    match value.as_str() {
        Some(s)
            if s.len() == 43
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') =>
        {
            Ok(())
        }
        _ => Err(invalid("invalid mission_s256")),
    }
}

fn lifetime(claims: &Map<String, Value>) -> f64 {
    let n = |k: &str| claims.get(k).and_then(Value::as_f64).unwrap_or(0.0);
    n("exp") - n("iat")
}

/// Verify an AAuth token: header `typ` and `dwk`, issuer, signature with
/// the issuer's JWKS, lifetime, and the type-specific claim rules of
/// draft-11, including:
///
/// - `aud` as a string or one-element array (normalised to a string);
/// - person tokens MUST NOT contain `scope` or `account` (Section 7.1.2);
/// - auth and person tokens live at most one hour;
/// - PS-issued auth tokens have `ps == iss`;
/// - `cnf.jwk` with a fully specified `alg` for all but resource tokens.
pub fn verify_token<R: JwksResolver + ?Sized>(
    token: &str,
    resolver: &R,
    validation: &TokenValidation,
) -> Result<VerifiedToken> {
    verify_token_with(token, resolver, validation, None)
}

/// [`verify_token`] plus a revocation check after all other checks; a
/// revoked token is `revoked_jwt`.
pub fn verify_token_with<R: JwksResolver + ?Sized>(
    token: &str,
    resolver: &R,
    validation: &TokenValidation,
    revocation: Option<&dyn RevocationChecker>,
) -> Result<VerifiedToken> {
    let now = validation.now.unwrap_or_else(unix_now);
    let unverified = decode_unverified(token)?;
    let token_type = unverified
        .typ()
        .and_then(TokenType::from_typ)
        .filter(|t| validation.expected_type.is_none_or(|e| e == *t))
        .ok_or_else(|| invalid("unexpected token type"))?;
    let c = &unverified.claims;
    let dwk = str_claim(c, "dwk")
        .filter(|d| token_type.allowed_dwk().contains(d))
        .ok_or_else(|| invalid("invalid dwk for token type"))?;
    let iss = str_claim(c, "iss")
        .filter(|i| is_server_identifier(i))
        .ok_or_else(|| invalid("iss is not a server identifier"))?;
    if validation
        .expected_issuer
        .as_deref()
        .is_some_and(|e| e != iss)
    {
        return Err(invalid("issuer mismatch"));
    }
    if token_type == TokenType::Agent {
        check_agent_claims(c)?;
    }
    let jwks = resolver
        .resolve(iss, dwk, unverified.kid())
        .ok_or_else(|| Error::new(ErrorCode::UnknownKey, "no JWKS for the issuer"))?;
    let verified = verify_jwt_with_jwks(token, &jwks)?;
    check_lifetime(&verified.claims, now)?;
    let skew = validation.max_clock_skew.unwrap_or(DEFAULT_MAX_CLOCK_SKEW);
    #[allow(clippy::cast_precision_loss)]
    if verified
        .claims
        .get("iat")
        .and_then(Value::as_f64)
        .is_some_and(|iat| iat > (now + skew) as f64)
    {
        return Err(Error::new(
            ErrorCode::ClockSkew,
            "token iat is in the future",
        ));
    }
    let header = verified.header;
    let mut claims = verified.claims;

    if token_type == TokenType::Agent {
        if let (Some(aud), Some(expected)) = (claims.get("aud"), &validation.expected_audience) {
            let ok = match aud {
                Value::String(s) => s == expected,
                Value::Array(items) => items.iter().any(|v| v.as_str() == Some(expected)),
                _ => false,
            };
            if !ok {
                return Err(invalid("agent token audience mismatch"));
            }
        }
    } else {
        let aud = single_audience(claims.get("aud"))?;
        if validation
            .expected_audience
            .as_deref()
            .is_some_and(|e| e != aud)
        {
            return Err(invalid("audience mismatch"));
        }
        claims.insert("aud".into(), Value::String(aud));
        let required: &[&str] = if token_type == TokenType::Resource {
            &["ps", "sub", "presented_jti", "agent_jkt"]
        } else {
            &["sub"]
        };
        for name in required {
            non_empty(&claims, name)?;
        }
        if matches!(token_type, TokenType::Auth | TokenType::Resource)
            && !str_claim(&claims, "ps").is_some_and(is_server_identifier)
        {
            return Err(invalid("invalid ps server identifier"));
        }
        if token_type == TokenType::Auth
            && dwk == "aauth-person.json"
            && str_claim(&claims, "ps") != Some(iss)
        {
            return Err(invalid("PS-issued auth token ps must equal iss"));
        }
        if token_type == TokenType::Person
            && (claims.contains_key("scope") || claims.contains_key("account"))
        {
            return Err(invalid(
                "person token must not contain scope or account (draft-11 Section 7.1.2)",
            ));
        }
        #[allow(clippy::cast_precision_loss)]
        let max = MAX_PERSON_TOKEN_LIFETIME as f64;
        if matches!(token_type, TokenType::Auth | TokenType::Person) && lifetime(&claims) > max {
            return Err(invalid("token lifetime exceeds one hour"));
        }
    }
    non_empty(&claims, "jti")?;
    if let Some(m) = claims.get("mission_s256") {
        check_mission_hash(m)?;
    }
    if claims.get("scope").is_some_and(|s| !s.is_string()) {
        return Err(invalid("invalid scope"));
    }
    let confirmation_key = if token_type == TokenType::Resource {
        None
    } else {
        let value = claims
            .get("cnf")
            .and_then(|c| c.get("jwk"))
            .filter(|j| j.is_object())
            .ok_or_else(|| invalid("missing cnf.jwk"))?;
        let jwk = Jwk::from_value(value)?;
        validate_jwk(&jwk, None)?;
        if let Some(bound) = &validation.request_signing_jwk
            && jwk.thumbprint()? != bound.thumbprint()?
        {
            return Err(Error::new(
                ErrorCode::InvalidKey,
                "confirmation key mismatch",
            ));
        }
        Some(jwk)
    };
    if let Some(checker) = revocation
        && checker.is_revoked(iss, str_claim(&claims, "jti").unwrap_or_default())
    {
        return Err(Error::new(ErrorCode::RevokedJwt, "token was revoked"));
    }
    Ok(VerifiedToken {
        token_type,
        header,
        claims,
        confirmation_key,
    })
}

/// Builds and signs AAuth tokens. `aud` is always written as a string.
#[derive(Debug, Clone)]
pub struct TokenBuilder {
    token_type: TokenType,
    claims: Map<String, Value>,
}

impl TokenBuilder {
    /// A token of `token_type` from `issuer` with metadata document `dwk`.
    pub fn new(token_type: TokenType, issuer: &str, dwk: &str) -> Self {
        let mut claims = Map::new();
        claims.insert("iss".into(), issuer.into());
        claims.insert("dwk".into(), dwk.into());
        Self { token_type, claims }
    }

    /// An agent token (`dwk` `aauth-agent.json`).
    pub fn agent(issuer: &str) -> Self {
        Self::new(TokenType::Agent, issuer, "aauth-agent.json")
    }

    /// A person token (`dwk` `aauth-person.json`).
    pub fn person(issuer: &str) -> Self {
        Self::new(TokenType::Person, issuer, "aauth-person.json")
    }

    /// An auth token issued by a person server (`dwk` `aauth-person.json`, `ps` = `iss`).
    pub fn auth_from_person_server(issuer: &str) -> Self {
        Self::new(TokenType::Auth, issuer, "aauth-person.json").claim("ps", issuer.into())
    }

    /// Set any claim.
    pub fn claim(mut self, name: &str, value: Value) -> Self {
        self.claims.insert(name.into(), value);
        self
    }

    /// `sub`.
    pub fn subject(self, sub: &str) -> Self {
        self.claim("sub", sub.into())
    }

    /// `aud`, written as a string.
    pub fn audience(self, aud: &str) -> Self {
        self.claim("aud", aud.into())
    }

    /// `jti`.
    pub fn jti(self, jti: &str) -> Self {
        self.claim("jti", jti.into())
    }

    /// `iat` and `exp`.
    pub fn lifetime(self, iat: i64, exp: i64) -> Self {
        self.claim("iat", iat.into()).claim("exp", exp.into())
    }

    /// `cnf.jwk`, the key the token holder signs requests with (public part only).
    pub fn confirmation_key(self, jwk: &Jwk) -> Self {
        let mut cnf = Map::new();
        cnf.insert("jwk".into(), jwk.to_public().to_value());
        self.claim("cnf", Value::Object(cnf))
    }

    /// Check the claims and sign the token.
    pub fn sign(self, key: &SigningKey, kid: &str) -> Result<String> {
        let t = self.token_type;
        let mut claims = self.claims;
        if let Some(Value::Array(items)) = claims.get("aud") {
            let [single @ Value::String(_)] = items.as_slice() else {
                return Err(invalid("token must name exactly one audience"));
            };
            let single = single.clone();
            claims.insert("aud".into(), single);
        }
        if !str_claim(&claims, "dwk").is_some_and(|d| t.allowed_dwk().contains(&d)) {
            return Err(invalid("invalid dwk for token type"));
        }
        if !str_claim(&claims, "iss").is_some_and(is_server_identifier) {
            return Err(invalid("iss is not a server identifier"));
        }
        if t == TokenType::Agent {
            check_agent_claims(&claims)?;
        } else {
            single_audience(claims.get("aud"))?;
            non_empty(&claims, "sub")?;
        }
        non_empty(&claims, "jti")?;
        let (Some(iat), Some(exp)) = (
            claims.get("iat").and_then(Value::as_i64),
            claims.get("exp").and_then(Value::as_i64),
        ) else {
            return Err(invalid("iat and exp are required"));
        };
        if exp <= iat {
            return Err(invalid("invalid token lifetime"));
        }
        if matches!(t, TokenType::Auth | TokenType::Person) && exp - iat > MAX_PERSON_TOKEN_LIFETIME
        {
            return Err(invalid("token lifetime exceeds one hour"));
        }
        if t == TokenType::Person
            && (claims.contains_key("scope") || claims.contains_key("account"))
        {
            return Err(invalid(
                "person token must not contain scope or account (draft-11 Section 7.1.2)",
            ));
        }
        if t != TokenType::Resource {
            let jwk = claims
                .get("cnf")
                .and_then(|c| c.get("jwk"))
                .ok_or_else(|| invalid("missing cnf.jwk"))
                .and_then(Jwk::from_value)?;
            validate_jwk(&jwk, None)?;
        }
        sign_jwt(&claims, key, kid, t.typ())
    }
}
