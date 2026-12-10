//! JSON Web Keys (RFC 7517) and JWK thumbprints (RFC 7638).

use crate::atoms::encoding::b64url_encode;
use crate::atoms::error::{Error, ErrorCode, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::fmt;

/// A JSON Web Key with the members AAuth uses. Unknown members are ignored.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type, `OKP` or `EC`.
    #[serde(default)]
    pub kty: String,
    /// Curve, `Ed25519` or `P-256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    /// Public key x coordinate (base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    /// Public key y coordinate for EC keys (base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    /// Private key (base64url). Never logged by `Debug`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub d: Option<String>,
    /// Fully specified algorithm, `Ed25519` or `ES256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    /// Key identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Public key use, normally `sig`.
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
}

impl fmt::Debug for Jwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jwk")
            .field("kty", &self.kty)
            .field("crv", &self.crv)
            .field("x", &self.x)
            .field("y", &self.y)
            .field("d", &self.d.as_ref().map(|_| "<redacted>"))
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .field("use", &self.key_use)
            .finish()
    }
}

fn required<'a>(value: &'a Option<String>, name: &str) -> Result<&'a str> {
    value
        .as_deref()
        .ok_or_else(|| Error::new(ErrorCode::InvalidKey, format!("JWK is missing {name}")))
}

fn json_string(value: &str) -> String {
    serde_json::Value::String(value.to_owned()).to_string()
}

impl Jwk {
    /// Parse a JWK from a JSON value.
    pub fn from_value(value: &Value) -> Result<Self> {
        if !value.is_object() {
            return Err(Error::new(
                ErrorCode::InvalidKey,
                "JWK must be a JSON object",
            ));
        }
        serde_json::from_value(value.clone())
            .map_err(|_| Error::new(ErrorCode::InvalidKey, "malformed JWK"))
    }

    /// The JWK as a JSON value.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// The public part of the key (drops `d`).
    pub fn to_public(&self) -> Self {
        Self {
            d: None,
            ..self.clone()
        }
    }

    /// The RFC 7638 canonical JSON of the required public members.
    pub fn thumbprint_input(&self) -> Result<String> {
        match self.kty.as_str() {
            "OKP" => Ok(format!(
                r#"{{"crv":{},"kty":"OKP","x":{}}}"#,
                json_string(required(&self.crv, "crv")?),
                json_string(required(&self.x, "x")?)
            )),
            "EC" => Ok(format!(
                r#"{{"crv":{},"kty":"EC","x":{},"y":{}}}"#,
                json_string(required(&self.crv, "crv")?),
                json_string(required(&self.x, "x")?),
                json_string(required(&self.y, "y")?)
            )),
            _ => Err(Error::new(
                ErrorCode::InvalidKey,
                "unsupported kty for thumbprint",
            )),
        }
    }

    /// RFC 7638 JWK thumbprint with SHA-256, base64url encoded.
    pub fn thumbprint(&self) -> Result<String> {
        Ok(b64url_encode(
            Sha256::digest(self.thumbprint_input()?.as_bytes()).as_slice(),
        ))
    }

    /// RFC 7638 JWK thumbprint with SHA-512, base64url encoded.
    pub fn thumbprint_sha512(&self) -> Result<String> {
        Ok(b64url_encode(
            Sha512::digest(self.thumbprint_input()?.as_bytes()).as_slice(),
        ))
    }
}

/// A JWK Set. Keys are kept as JSON so that unrelated keys of other types
/// do not prevent use of the set; only the selected key is parsed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Jwks {
    /// The keys.
    #[serde(default)]
    pub keys: Vec<Value>,
}

impl Jwks {
    /// A set from parsed keys (private members are dropped).
    pub fn new(keys: impl IntoIterator<Item = Jwk>) -> Self {
        Self {
            keys: keys.into_iter().map(|k| k.to_public().to_value()).collect(),
        }
    }

    /// Parse a JWK Set document.
    pub fn from_value(value: &Value) -> Result<Self> {
        match value.get("keys") {
            Some(Value::Array(keys)) => Ok(Self { keys: keys.clone() }),
            _ => Err(Error::new(ErrorCode::UnknownKey, "invalid JWKS")),
        }
    }

    /// Select exactly one key by `kid`.
    pub fn select(&self, kid: &str) -> Result<Jwk> {
        let mut matches = self
            .keys
            .iter()
            .filter(|k| k.get("kid").and_then(Value::as_str) == Some(kid));
        match (matches.next(), matches.next()) {
            (Some(key), None) => Jwk::from_value(key),
            _ => Err(Error::new(
                ErrorCode::UnknownKey,
                "missing or ambiguous issuer key",
            )),
        }
    }
}

/// Looks up the JWKS of a token issuer, normally by fetching
/// `{iss}/.well-known/{dwk}` and its `jwks_uri`. Implementations decide on
/// caching and network access; this crate does no I/O.
///
/// The `kid` is the key the caller is looking for; an implementation
/// with a cache should refetch once when the cached set lacks it.
pub trait JwksResolver {
    /// The JWKS for `issuer`, or `None` if it cannot be found.
    fn resolve(&self, issuer: &str, dwk: &str, kid: Option<&str>) -> Option<Jwks>;
}

impl<F> JwksResolver for F
where
    F: Fn(&str, &str, Option<&str>) -> Option<Jwks>,
{
    fn resolve(&self, issuer: &str, dwk: &str, kid: Option<&str>) -> Option<Jwks> {
        self(issuer, dwk, kid)
    }
}

/// A fixed JWKS for every issuer (useful for tests and pinned keys).
impl JwksResolver for Jwks {
    fn resolve(&self, _issuer: &str, _dwk: &str, _kid: Option<&str>) -> Option<Jwks> {
        Some(self.clone())
    }
}

impl Jwks {
    /// The JWK Set document `{"keys": [...]}`.
    pub fn to_value(&self) -> Value {
        serde_json::json!({ "keys": self.keys })
    }
}
