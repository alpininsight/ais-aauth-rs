//! The `Signature-Key` field (draft-hardt-httpbis-signature-key-09).
//!
//! The field is a Dictionary keyed by signature label. The member for the
//! label of a signature is a Token naming the scheme, with parameters, for
//! example `sig=jwt;jwt="eyJ..."`. Other members are ignored.
//!
//! Schemes:
//!
//! | scheme     | parameters                     | key comes from                         |
//! |------------|--------------------------------|----------------------------------------|
//! | `hwk`      | `kty`, `crv`, `x`, `y`, `alg`  | the parameters (inline public key)     |
//! | `jkt-jwt`  | `jwt`                          | `cnf.jwk` of a self-issued delegation  |
//! | `jwks_uri` | `id`, `dwk`, `kid`             | `{id}/.well-known/{dwk}` -> `jwks_uri` |
//! | `jwt`      | `jwt`                          | `cnf.jwk` of an issuer-signed JWT      |
//! | `x509`     | `x5u`, `x5t`                   | a certificate (not verified here)      |

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::sfv::{BareItem, Dictionary, Item, Member, Parameters, parse_dictionary};
use crate::molecules::keys::VerifyingKey;

/// The member of `Signature-Key` for one signature label.
#[derive(Debug, Clone, PartialEq)]
pub struct SignatureKeyMember {
    /// The signature label.
    pub label: String,
    /// The scheme, for example `jwt`, `hwk` or `jwks_uri`.
    pub scheme: String,
    /// The scheme parameters.
    pub params: Parameters,
}

/// A `Signature-Key` member, read according to its scheme.
#[derive(Debug, Clone, PartialEq)]
pub enum SignatureKeyScheme {
    /// `hwk`: an inline public key. The JWK members are taken from the parameters.
    Hwk {
        /// The public key as a JWK (`kty`, `crv`, `x`, `y`, `alg`).
        jwk: crate::molecules::jwk::Jwk,
    },
    /// `jkt-jwt`: a self-issued key delegation JWT.
    JktJwt {
        /// The delegation JWT.
        jwt: String,
    },
    /// `jwks_uri`: a key published by a server.
    JwksUri {
        /// The signer identifier (a server identifier).
        id: String,
        /// The well-known metadata document name, such as `aauth-agent.json`.
        dwk: String,
        /// The key identifier in the JWKS.
        kid: String,
    },
    /// `jwt`: a JWT whose `cnf.jwk` is the signing key.
    Jwt {
        /// The JWT.
        jwt: String,
    },
    /// `x509`: a certificate URL and its SHA-256 thumbprint.
    X509 {
        /// The certificate URL.
        x5u: String,
        /// The SHA-256 certificate thumbprint.
        x5t: Vec<u8>,
    },
}

impl SignatureKeyScheme {
    /// The scheme token.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Hwk { .. } => "hwk",
            Self::JktJwt { .. } => "jkt-jwt",
            Self::JwksUri { .. } => "jwks_uri",
            Self::Jwt { .. } => "jwt",
            Self::X509 { .. } => "x509",
        }
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidSignature, message)
}

impl SignatureKeyMember {
    /// A string parameter.
    pub fn param_str(&self, name: &str) -> Option<&str> {
        self.params.get(name).and_then(BareItem::as_str)
    }

    fn required_str(&self, name: &str) -> Result<String> {
        match self.param_str(name) {
            Some(v) if !v.is_empty() => Ok(v.to_owned()),
            _ => Err(invalid(format!(
                "Signature-Key {} scheme requires a {name} parameter",
                self.scheme
            ))),
        }
    }

    /// Read the member by scheme. Unknown schemes are `unsupported_scheme`;
    /// missing or mistyped parameters are `invalid_signature`.
    pub fn parse_scheme(&self) -> Result<SignatureKeyScheme> {
        match self.scheme.as_str() {
            "hwk" => {
                let get = |n: &str| self.param_str(n).map(str::to_owned);
                let jwk = crate::molecules::jwk::Jwk {
                    kty: self.required_str("kty")?,
                    crv: get("crv"),
                    x: get("x"),
                    y: get("y"),
                    alg: get("alg"),
                    ..Default::default()
                };
                Ok(SignatureKeyScheme::Hwk { jwk })
            }
            "jkt-jwt" => Ok(SignatureKeyScheme::JktJwt {
                jwt: self.required_str("jwt")?,
            }),
            "jwks_uri" => Ok(SignatureKeyScheme::JwksUri {
                id: self.required_str("id")?,
                dwk: self.required_str("dwk")?,
                kid: self.required_str("kid")?,
            }),
            "jwt" => Ok(SignatureKeyScheme::Jwt {
                jwt: self.required_str("jwt")?,
            }),
            "x509" => {
                let x5t = self
                    .params
                    .get("x5t")
                    .and_then(BareItem::as_bytes)
                    .filter(|b| !b.is_empty())
                    .ok_or_else(|| {
                        invalid("Signature-Key x509 scheme requires an x5t byte sequence")
                    })?
                    .to_vec();
                Ok(SignatureKeyScheme::X509 {
                    x5u: self.required_str("x5u")?,
                    x5t,
                })
            }
            other => Err(Error::new(
                ErrorCode::UnsupportedScheme,
                format!("Signature-Key scheme {other} is not supported"),
            )),
        }
    }

    /// The AAuth agent profile: only the `jwt` scheme is accepted
    /// (`unsupported_scheme` otherwise), and it needs a non-empty `jwt`
    /// string parameter (`invalid_signature` otherwise).
    pub fn require_jwt(&self) -> Result<&str> {
        if self.scheme != "jwt" {
            return Err(Error::new(
                ErrorCode::UnsupportedScheme,
                format!(
                    "Signature-Key scheme {} is not accepted, AAuth agents use jwt",
                    self.scheme
                ),
            ));
        }
        match self.param_str("jwt") {
            Some(token) if !token.is_empty() => Ok(token),
            _ => Err(invalid("Signature-Key jwt scheme requires a jwt parameter")),
        }
    }
}

/// Select and parse the `Signature-Key` member for `label`. A malformed
/// field, a missing member, an inner list or a scheme that is not a Token
/// are `invalid_signature`.
pub fn parse_signature_key(header: &str, label: &str) -> Result<SignatureKeyMember> {
    let dict = parse_dictionary(header).map_err(|_| invalid("malformed Signature-Key"))?;
    match dict.get(label) {
        None => Err(invalid("no Signature-Key member for the signature label")),
        Some(Member::InnerList(_)) => Err(invalid("Signature-Key member is an inner list")),
        Some(Member::Item(item)) => {
            let scheme = item
                .bare_item
                .as_token()
                .ok_or_else(|| invalid("Signature-Key scheme must be a token"))?;
            Ok(SignatureKeyMember {
                label: label.to_owned(),
                scheme: scheme.to_owned(),
                params: item.params.clone(),
            })
        }
    }
}

/// False only if `header` is a valid Dictionary without a member for `label`.
pub fn has_member(header: &str, label: &str) -> bool {
    parse_dictionary(header).map_or(true, |d| d.contains_key(label))
}

fn build(label: &str, scheme: &str, params: &[(&str, BareItem)]) -> String {
    let mut item = Item::new(BareItem::Token(scheme.into()));
    for (name, value) in params {
        item.params.insert(*name, value.clone());
    }
    let mut dict = Dictionary::default();
    dict.insert(label, Member::Item(item));
    dict.serialize()
}

fn s(value: &str) -> BareItem {
    BareItem::String(value.to_owned())
}

/// Build `label=jwt;jwt="<token>"`.
pub fn build_jwt_signature_key(label: &str, jwt: &str) -> String {
    build(label, "jwt", &[("jwt", s(jwt))])
}

/// Build `label=jkt-jwt;jwt="<delegation token>"`.
pub fn build_jkt_jwt_signature_key(label: &str, jwt: &str) -> String {
    build(label, "jkt-jwt", &[("jwt", s(jwt))])
}

/// Build `label=hwk;alg=..;kty=..;crv=..;x=..[;y=..]` from a public key.
pub fn build_hwk_signature_key(label: &str, key: &VerifyingKey) -> String {
    let jwk = key.to_jwk();
    let mut params = vec![("alg", s(key.algorithm().jws_name())), ("kty", s(&jwk.kty))];
    for (name, value) in [("crv", &jwk.crv), ("x", &jwk.x), ("y", &jwk.y)] {
        if let Some(v) = value {
            params.push((name, s(v)));
        }
    }
    build(label, "hwk", &params)
}

/// Build `label=jwks_uri;id="..";dwk="..";kid=".."`.
pub fn build_jwks_uri_signature_key(label: &str, id: &str, dwk: &str, kid: &str) -> String {
    build(
        label,
        "jwks_uri",
        &[("id", s(id)), ("dwk", s(dwk)), ("kid", s(kid))],
    )
}

/// Build `label=x509;x5u="..";x5t=:..:` (`x5t` is the SHA-256 certificate thumbprint).
pub fn build_x509_signature_key(label: &str, x5u: &str, x5t: &[u8]) -> String {
    build(
        label,
        "x509",
        &[
            ("x5u", s(x5u)),
            ("x5t", BareItem::ByteSequence(x5t.to_vec())),
        ],
    )
}
