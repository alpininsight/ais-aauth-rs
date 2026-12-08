//! Signing and verifying keys for Ed25519 and ES256.
//!
//! ES256 signatures are always the fixed-size `r || s` form (64 bytes), as
//! RFC 9421 Section 3.3.4 and RFC 7518 Section 3.4 require. DER is neither
//! produced nor accepted.

use crate::atoms::encoding::{b64url_decode, b64url_encode};
use crate::atoms::error::{Error, ErrorCode, Result};
use crate::molecules::jwk::Jwk;
use ed25519_dalek as ed;
use p256::ecdsa as es;
use std::fmt;

/// Supported signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// Ed25519 (RFC 8032), JOSE name `Ed25519` (RFC 9864), HTTP signature name `ed25519`.
    Ed25519,
    /// ECDSA with P-256 and SHA-256, JOSE name `ES256`, HTTP signature name `ecdsa-p256-sha256`.
    Es256,
}

impl Algorithm {
    /// The fully specified JOSE algorithm name.
    pub const fn jws_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::Es256 => "ES256",
        }
    }

    /// Parse a JOSE algorithm name. `EdDSA` and `none` are not accepted.
    pub fn from_jws_name(name: &str) -> Option<Self> {
        match name {
            "Ed25519" => Some(Self::Ed25519),
            "ES256" => Some(Self::Es256),
            _ => None,
        }
    }

    /// The RFC 9421 algorithm name.
    pub const fn http_signature_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Es256 => "ecdsa-p256-sha256",
        }
    }

    /// The JWK `kty` and `crv` that belong to the algorithm.
    pub const fn key_type(self) -> (&'static str, &'static str) {
        match self {
            Self::Ed25519 => ("OKP", "Ed25519"),
            Self::Es256 => ("EC", "P-256"),
        }
    }
}

fn bad_key() -> Error {
    Error::new(ErrorCode::InvalidKey, "invalid key material")
}

fn decode_32(value: Option<&str>) -> Result<[u8; 32]> {
    let bytes = value.and_then(b64url_decode).ok_or_else(bad_key)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| bad_key())
}

/// Check that a JWK names a supported, fully specified `alg` that matches
/// its `kty` and `crv` (Signature-Key Section 3.3), and optionally an
/// expected algorithm. Returns the algorithm.
pub fn validate_jwk(jwk: &Jwk, expected: Option<Algorithm>) -> Result<Algorithm> {
    let alg = jwk
        .alg
        .as_deref()
        .and_then(Algorithm::from_jws_name)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::UnsupportedAlgorithm,
                "missing or unsupported fully-specified alg",
            )
        })?;
    let (kty, crv) = alg.key_type();
    if jwk.kty != kty || jwk.crv.as_deref() != Some(crv) || expected.is_some_and(|e| e != alg) {
        return Err(Error::new(
            ErrorCode::InvalidKey,
            "key type, curve, or algorithm mismatch",
        ));
    }
    VerifyingKey::from_parts(jwk, alg)?;
    Ok(alg)
}

/// A public key for verifying signatures.
#[derive(Clone, PartialEq, Eq)]
pub enum VerifyingKey {
    /// Ed25519 public key.
    Ed25519(ed::VerifyingKey),
    /// P-256 public key.
    Es256(es::VerifyingKey),
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VerifyingKey")
            .field(&self.algorithm())
            .field(&self.to_jwk().kid)
            .finish()
    }
}

impl VerifyingKey {
    /// Build from a public JWK. The JWK must carry a matching `alg`.
    pub fn from_jwk(jwk: &Jwk) -> Result<Self> {
        let alg = validate_jwk(jwk, None)?;
        Self::from_parts(jwk, alg)
    }

    fn from_parts(jwk: &Jwk, alg: Algorithm) -> Result<Self> {
        match alg {
            Algorithm::Ed25519 => {
                let x = decode_32(jwk.x.as_deref())?;
                ed::VerifyingKey::from_bytes(&x)
                    .map(Self::Ed25519)
                    .map_err(|_| bad_key())
            }
            Algorithm::Es256 => {
                let x = decode_32(jwk.x.as_deref())?;
                let y = decode_32(jwk.y.as_deref())?;
                let mut sec1 = Vec::with_capacity(65);
                sec1.push(0x04);
                sec1.extend_from_slice(&x);
                sec1.extend_from_slice(&y);
                es::VerifyingKey::from_sec1_bytes(&sec1)
                    .map(Self::Es256)
                    .map_err(|_| bad_key())
            }
        }
    }

    /// The algorithm of this key.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ed25519(_) => Algorithm::Ed25519,
            Self::Es256(_) => Algorithm::Es256,
        }
    }

    /// The public JWK with `alg`, `use` and `kid` set; `kid` is the RFC 7638 thumbprint.
    pub fn to_jwk(&self) -> Jwk {
        let mut jwk = match self {
            Self::Ed25519(k) => Jwk {
                kty: "OKP".into(),
                crv: Some("Ed25519".into()),
                x: Some(b64url_encode(k.as_bytes())),
                ..Jwk::default()
            },
            Self::Es256(k) => {
                let point = k.to_sec1_point(false);
                Jwk {
                    kty: "EC".into(),
                    crv: Some("P-256".into()),
                    x: point.x().map(|v| b64url_encode(v.as_slice())),
                    y: point.y().map(|v| b64url_encode(v.as_slice())),
                    ..Jwk::default()
                }
            }
        };
        jwk.alg = Some(self.algorithm().jws_name().into());
        jwk.key_use = Some("sig".into());
        jwk.kid = jwk.thumbprint().ok();
        jwk
    }

    /// Verify a signature. ES256 signatures must be 64 bytes `r || s`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let fail = || Error::new(ErrorCode::InvalidSignature, "signature verification failed");
        match self {
            Self::Ed25519(k) => {
                let sig = ed::Signature::from_slice(signature).map_err(|_| fail())?;
                k.verify_strict(message, &sig).map_err(|_| fail())
            }
            Self::Es256(k) => {
                use es::signature::Verifier as _;
                if signature.len() != 64 {
                    return Err(fail());
                }
                let sig = es::Signature::from_slice(signature).map_err(|_| fail())?;
                k.verify(message, &sig).map_err(|_| fail())
            }
        }
    }
}

/// A private key for signing.
#[derive(Clone)]
pub enum SigningKey {
    /// Ed25519 private key.
    Ed25519(ed::SigningKey),
    /// P-256 private key.
    Es256(es::SigningKey),
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SigningKey")
            .field(&self.algorithm())
            .field(&"<redacted>")
            .finish()
    }
}

impl SigningKey {
    /// An Ed25519 key from its 32-byte seed.
    pub fn from_ed25519_seed(seed: &[u8; 32]) -> Self {
        Self::Ed25519(ed::SigningKey::from_bytes(seed))
    }

    /// A P-256 key from its 32-byte big-endian scalar.
    pub fn from_p256_scalar(scalar: &[u8]) -> Result<Self> {
        es::SigningKey::from_slice(scalar)
            .map(Self::Es256)
            .map_err(|_| bad_key())
    }

    /// Build from a private JWK (with `d`). The public members must match `d`.
    pub fn from_jwk(jwk: &Jwk) -> Result<Self> {
        let alg = validate_jwk(jwk, None)?;
        let d = jwk
            .d
            .as_deref()
            .and_then(b64url_decode)
            .ok_or_else(bad_key)?;
        let key = match alg {
            Algorithm::Ed25519 => {
                let seed = <[u8; 32]>::try_from(d.as_slice()).map_err(|_| bad_key())?;
                Self::from_ed25519_seed(&seed)
            }
            Algorithm::Es256 => Self::from_p256_scalar(&d)?,
        };
        if key.verifying_key().to_jwk().thumbprint()? != jwk.thumbprint()? {
            return Err(Error::new(
                ErrorCode::InvalidKey,
                "private key does not match public members",
            ));
        }
        Ok(key)
    }

    /// The algorithm of this key.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ed25519(_) => Algorithm::Ed25519,
            Self::Es256(_) => Algorithm::Es256,
        }
    }

    /// The matching public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        match self {
            Self::Ed25519(k) => VerifyingKey::Ed25519(k.verifying_key()),
            Self::Es256(k) => VerifyingKey::Es256(*k.verifying_key()),
        }
    }

    /// The public JWK (see [`VerifyingKey::to_jwk`]).
    pub fn public_jwk(&self) -> Jwk {
        self.verifying_key().to_jwk()
    }

    /// Sign a message. ES256 uses deterministic nonces (RFC 6979) and
    /// returns 64 bytes `r || s`.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed25519(k) => {
                use ed::Signer as _;
                k.sign(message).to_bytes().to_vec()
            }
            Self::Es256(k) => {
                use es::signature::Signer as _;
                let sig: es::Signature = k.sign(message);
                sig.to_bytes().to_vec()
            }
        }
    }
}
