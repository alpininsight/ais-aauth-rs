//! Compact JWS for AAuth tokens: `Ed25519` (RFC 9864), `ES256` and `ES384`.
//! `EdDSA`, `none` and all other algorithms are rejected.

use crate::atoms::encoding::{b64url_decode, b64url_encode};
use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::json::parse_object;
use crate::molecules::jwk::{Jwk, Jwks};
use crate::molecules::keys::{Algorithm, SigningKey, VerifyingKey, validate_jwk};
use serde_json::{Map, Value};

/// A decoded JWT. Only values returned by the `verify_*` functions are verified.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedJwt {
    /// The protected header.
    pub header: Map<String, Value>,
    /// The claims.
    pub claims: Map<String, Value>,
    signing_input: String,
    signature: Vec<u8>,
}

impl DecodedJwt {
    /// A string header member.
    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.header.get(name).and_then(Value::as_str)
    }
    /// A string claim.
    pub fn claim_str(&self, name: &str) -> Option<&str> {
        self.claims.get(name).and_then(Value::as_str)
    }
    /// The `typ` header.
    pub fn typ(&self) -> Option<&str> {
        self.header_str("typ")
    }
    /// The `kid` header.
    pub fn kid(&self) -> Option<&str> {
        self.header_str("kid")
    }
}

fn invalid_jwt(message: &str) -> Error {
    Error::new(ErrorCode::InvalidJwt, message)
}

/// Decode a compact JWT without verifying it. Duplicate JSON members are rejected.
pub fn decode_unverified(token: &str) -> Result<DecodedJwt> {
    let err = || invalid_jwt("cannot decode JWT");
    let parts: Vec<&str> = token.split('.').collect();
    let [h, p, s] = parts.as_slice() else {
        return Err(err());
    };
    let header = b64url_decode(h)
        .and_then(|b| parse_object(&b))
        .ok_or_else(err)?;
    let claims = b64url_decode(p)
        .and_then(|b| parse_object(&b))
        .ok_or_else(err)?;
    let signature = b64url_decode(s).ok_or_else(err)?;
    Ok(DecodedJwt {
        header,
        claims,
        signing_input: format!("{h}.{p}"),
        signature,
    })
}

fn header_algorithm(jwt: &DecodedJwt) -> Result<Algorithm> {
    jwt.header_str("alg")
        .and_then(Algorithm::from_jws_name)
        .ok_or_else(|| Error::new(ErrorCode::UnsupportedAlgorithm, "unsupported JWT algorithm"))
}

/// Verify a JWT signature with one key. The key's `alg` must equal the header `alg`.
pub fn verify_jwt_with_key(token: &str, jwk: &Jwk) -> Result<DecodedJwt> {
    let jwt = decode_unverified(token)?;
    let alg = header_algorithm(&jwt)?;
    if jwt.header.contains_key("crit") {
        return Err(invalid_jwt("crit header parameters are not supported"));
    }
    validate_jwk(jwk, Some(alg))?;
    VerifyingKey::from_jwk(jwk)?
        .verify(jwt.signing_input.as_bytes(), &jwt.signature)
        .map_err(|_| invalid_jwt("JWT signature verification failed"))?;
    Ok(jwt)
}

/// Verify a JWT signature with the single key in `jwks` whose `kid` equals the header `kid`.
pub fn verify_jwt_with_jwks(token: &str, jwks: &Jwks) -> Result<DecodedJwt> {
    let jwt = decode_unverified(token)?;
    header_algorithm(&jwt)?;
    let kid = jwt
        .kid()
        .filter(|k| !k.is_empty())
        .ok_or_else(|| invalid_jwt("JWT missing kid"))?;
    let key = jwks.select(kid)?;
    verify_jwt_with_key(token, &key)
}

/// Check `iat` and `exp`: both numeric, `exp` in the future (`expired_jwt`
/// otherwise) and after `iat`.
pub fn check_lifetime(claims: &Map<String, Value>, now: i64) -> Result<()> {
    let number = |name: &str| {
        claims
            .get(name)
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .ok_or_else(|| invalid_jwt(&format!("JWT missing or invalid {name}")))
    };
    let iat = number("iat")?;
    let exp = number("exp")?;
    #[allow(clippy::cast_precision_loss)]
    let now = now as f64;
    if exp <= now {
        return Err(Error::new(ErrorCode::ExpiredJwt, "token has expired"));
    }
    if exp <= iat {
        return Err(invalid_jwt("invalid token lifetime"));
    }
    Ok(())
}

/// Sign claims as a compact JWS with header `{alg, kid, typ}`.
pub fn sign_jwt(
    claims: &Map<String, Value>,
    key: &SigningKey,
    kid: &str,
    typ: &str,
) -> Result<String> {
    let mut header = Map::new();
    header.insert("kid".into(), kid.into());
    header.insert("typ".into(), typ.into());
    sign_jwt_with_header(header, claims, key)
}

/// Sign claims as a compact JWS. `alg` is set from the key; the other
/// header members are taken as given.
pub fn sign_jwt_with_header(
    mut header: Map<String, Value>,
    claims: &Map<String, Value>,
    key: &SigningKey,
) -> Result<String> {
    header.insert("alg".into(), key.algorithm().jws_name().into());
    let encode = |v: &Map<String, Value>| {
        serde_json::to_vec(v)
            .map(|b| b64url_encode(&b))
            .map_err(|_| invalid_jwt("cannot encode JWT"))
    };
    let signing_input = format!("{}.{}", encode(&header)?, encode(claims)?);
    let signature = key.sign(signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", b64url_encode(&signature)))
}
