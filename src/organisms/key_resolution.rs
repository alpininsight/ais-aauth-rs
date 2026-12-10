//! Find the key that signed a request from its `Signature-Key` member
//! (draft-hardt-httpbis-signature-key-09 Section 3), and verify the
//! request with it.
//!
//! Network access stays with the caller: `jwks_uri` and `jwt` keys are
//! looked up through a [`JwksResolver`].

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::identifiers::is_server_identifier;
use crate::molecules::jwk::{Jwk, JwksResolver};
use crate::molecules::keys::SigningKey;
use crate::molecules::keys::{VerifyingKey, validate_jwk};
use crate::molecules::request::HttpRequest;
use crate::molecules::signature_key::{
    SignatureKeyMember, SignatureKeyScheme, parse_signature_key,
};
use crate::organisms::http_signature::{
    VerifiedSignature, VerifyOptions, check_signature_input, verify_with_key,
};
use crate::organisms::jws::sign_jwt_with_header;
use crate::organisms::jws::{
    DecodedJwt, check_lifetime, decode_unverified, verify_jwt_with_jwks, verify_jwt_with_key,
};
use serde_json::{Map, Value};

/// `typ` of a `jkt-jwt` delegation token with a SHA-256 thumbprint issuer.
pub const JKT_S256_TYP: &str = "jkt-s256+jwt";
/// `typ` of a `jkt-jwt` delegation token with a SHA-512 thumbprint issuer.
pub const JKT_S512_TYP: &str = "jkt-s512+jwt";

/// The schemes [`verify_signed_request`] accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedSchemes(Vec<String>);

impl AcceptedSchemes {
    /// All schemes this crate can verify: `hwk`, `jkt-jwt`, `jwks_uri` and `jwt`.
    pub fn all() -> Self {
        Self::only(&["hwk", "jkt-jwt", "jwks_uri", "jwt"])
    }

    /// Only the given schemes.
    pub fn only(schemes: &[&str]) -> Self {
        Self(schemes.iter().map(|s| (*s).to_owned()).collect())
    }

    /// The AAuth agent profile: `jwt` only.
    pub fn aauth_agent() -> Self {
        Self::only(&["jwt"])
    }

    /// True if `scheme` is accepted.
    pub fn accepts(&self, scheme: &str) -> bool {
        self.0.iter().any(|s| s == scheme)
    }
}

impl Default for AcceptedSchemes {
    fn default() -> Self {
        Self::all()
    }
}

/// The key a `Signature-Key` member led to.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedKey {
    /// The member as read.
    pub scheme: SignatureKeyScheme,
    /// The key that must have signed the request.
    pub key: VerifyingKey,
    /// The `keyid` the member names besides the key thumbprint, if any
    /// (`kid` for `jwks_uri`, `cnf.jwk.kid` for `jwt` and `jkt-jwt`).
    pub key_id: Option<String>,
    /// The verified JWT for `jwt` and `jkt-jwt`.
    pub jwt: Option<DecodedJwt>,
}

fn invalid_jwt(message: &str) -> Error {
    Error::new(ErrorCode::InvalidJwt, message)
}

fn confirmation_key(jwt: &DecodedJwt) -> Result<(VerifyingKey, Option<String>)> {
    let value = jwt
        .claims
        .get("cnf")
        .and_then(|c| c.get("jwk"))
        .filter(|j| j.is_object())
        .ok_or_else(|| invalid_jwt("JWT missing cnf.jwk"))?;
    let jwk = Jwk::from_value(value)?;
    validate_jwk(&jwk, None)?;
    Ok((VerifyingKey::from_jwk(&jwk)?, jwk.kid.clone()))
}

/// Verify a `jkt-jwt` delegation token (signature-key-09 Section 3.4):
/// `typ` is `jkt-s256+jwt` or `jkt-s512+jwt`, the header `jwk` signs the
/// token, `iss` is `urn:jkt:sha-256:<thumbprint>` (or `sha-512`) of that
/// key, and `cnf.jwk` is the delegated key that signs requests.
pub fn verify_jkt_jwt(token: &str, now: i64) -> Result<(DecodedJwt, Jwk)> {
    let unverified = decode_unverified(token)?;
    let hash = match unverified.typ() {
        Some(JKT_S256_TYP) => "sha-256",
        Some(JKT_S512_TYP) => "sha-512",
        _ => {
            return Err(invalid_jwt(
                "jkt-jwt typ must be jkt-s256+jwt or jkt-s512+jwt",
            ));
        }
    };
    let header_jwk = unverified
        .header
        .get("jwk")
        .filter(|j| j.is_object())
        .ok_or_else(|| invalid_jwt("jkt-jwt header missing jwk"))
        .and_then(Jwk::from_value)?;
    let thumbprint = if hash == "sha-256" {
        header_jwk.thumbprint()?
    } else {
        header_jwk.thumbprint_sha512()?
    };
    if unverified.claim_str("iss") != Some(format!("urn:jkt:{hash}:{thumbprint}").as_str()) {
        return Err(invalid_jwt(
            "jkt-jwt iss does not match the header jwk thumbprint",
        ));
    }
    let verified = verify_jwt_with_key(token, &header_jwk)?;
    check_lifetime(&verified.claims, now)?;
    Ok((verified, header_jwk))
}

/// Resolve the key for a `Signature-Key` member.
///
/// - `hwk`: the inline key (needs a fully specified `alg`).
/// - `jwks_uri`: `id` must be a server identifier; the key with `kid` in
///   the signer's JWKS (`unknown_key` if there is none).
/// - `jwt`: the JWT is verified with its issuer's JWKS (`iss`, `dwk` and
///   header `kid`), its lifetime is checked, and `cnf.jwk` is the key.
///   This is the generic scheme; AAuth token rules are checked by
///   [`crate::templates::tokens::verify_token`].
/// - `jkt-jwt`: see [`verify_jkt_jwt`].
/// - `x509`: `unsupported_scheme`, certificate validation is not implemented
///   (as in the Python and JS references).
pub fn resolve_signature_key<R: JwksResolver + ?Sized>(
    member: &SignatureKeyMember,
    resolver: &R,
    now: i64,
) -> Result<ResolvedKey> {
    let scheme = member.parse_scheme()?;
    let (key, key_id, jwt) = match &scheme {
        SignatureKeyScheme::Hwk { jwk } => {
            validate_jwk(jwk, None)?;
            (VerifyingKey::from_jwk(jwk)?, None, None)
        }
        SignatureKeyScheme::JwksUri { id, dwk, kid } => {
            if !is_server_identifier(id) {
                return Err(Error::new(
                    ErrorCode::InvalidKey,
                    "jwks_uri id is not a server identifier",
                ));
            }
            let jwks = resolver
                .resolve(id, dwk, Some(kid))
                .ok_or_else(|| Error::new(ErrorCode::UnknownKey, "no JWKS for the signer"))?;
            let jwk = jwks.select(kid)?;
            validate_jwk(&jwk, None)?;
            (VerifyingKey::from_jwk(&jwk)?, Some(kid.clone()), None)
        }
        SignatureKeyScheme::Jwt { jwt } => {
            let unverified = decode_unverified(jwt)?;
            let (Some(iss), Some(dwk)) = (
                unverified.claim_str("iss").filter(|v| !v.is_empty()),
                unverified.claim_str("dwk").filter(|v| !v.is_empty()),
            ) else {
                return Err(invalid_jwt("JWT missing iss or dwk"));
            };
            let jwks = resolver
                .resolve(iss, dwk, unverified.kid())
                .ok_or_else(|| Error::new(ErrorCode::UnknownKey, "no JWKS for the issuer"))?;
            let verified = verify_jwt_with_jwks(jwt, &jwks)?;
            check_lifetime(&verified.claims, now)?;
            let (key, kid) = confirmation_key(&verified)?;
            (key, kid, Some(verified))
        }
        SignatureKeyScheme::JktJwt { jwt } => {
            let (verified, _) = verify_jkt_jwt(jwt, now)?;
            let (key, kid) = confirmation_key(&verified)?;
            (key, kid, Some(verified))
        }
        SignatureKeyScheme::X509 { .. } => {
            return Err(Error::new(
                ErrorCode::UnsupportedScheme,
                "x509 certificate validation is not implemented",
            ));
        }
    };
    Ok(ResolvedKey {
        scheme,
        key,
        key_id,
        jwt,
    })
}

/// Verify a request whose key comes from its own `Signature-Key` header.
///
/// The key-independent checks of [`crate::verify_request_signature`] run
/// first, so no lookup happens for a request that fails them. Then the
/// scheme must be in `accepted` (`unsupported_scheme` otherwise), the key is
/// resolved with [`resolve_signature_key`], and the signature is checked.
/// A `keyid` must equal the key thumbprint or the key id the member names.
pub fn verify_signed_request<R: JwksResolver + ?Sized>(
    request: &HttpRequest,
    resolver: &R,
    accepted: &AcceptedSchemes,
    options: &VerifyOptions,
) -> Result<(VerifiedSignature, ResolvedKey)> {
    let params = check_signature_input(request, options)?;
    let header = request
        .header("signature-key")
        .ok_or_else(|| Error::new(ErrorCode::InvalidSignature, "missing Signature-Key"))?;
    let member = parse_signature_key(&header, params.label())?;
    if !accepted.accepts(&member.scheme) {
        return Err(Error::new(
            ErrorCode::UnsupportedScheme,
            format!("Signature-Key scheme {} is not accepted", member.scheme),
        ));
    }
    let resolved = resolve_signature_key(&member, resolver, options.now)?;
    let key_id = resolved.key_id.as_deref().or(options.key_id.as_deref());
    let verified = verify_with_key(request, params, &resolved.key, key_id)?;
    Ok((verified, resolved))
}

/// Build a `jkt-jwt` delegation token: `enclave` (for example a hardware
/// key) delegates to `delegated`, the key that will sign requests. The
/// issuer is `urn:jkt:sha-256:<thumbprint of enclave>`.
pub fn build_jkt_jwt(enclave: &SigningKey, delegated: &Jwk, iat: i64, exp: i64) -> Result<String> {
    let enclave_jwk = enclave.public_jwk();
    let mut public = enclave_jwk.to_public();
    public.kid = None;
    public.key_use = None;
    let mut header = Map::new();
    header.insert("typ".into(), JKT_S256_TYP.into());
    header.insert("jwk".into(), public.to_value());
    let mut claims = Map::new();
    claims.insert(
        "iss".into(),
        format!("urn:jkt:sha-256:{}", enclave_jwk.thumbprint()?).into(),
    );
    claims.insert("iat".into(), iat.into());
    claims.insert("exp".into(), exp.into());
    let mut cnf = Map::new();
    cnf.insert("jwk".into(), delegated.to_public().to_value());
    claims.insert("cnf".into(), Value::Object(cnf));
    sign_jwt_with_header(header, &claims, enclave)
}
