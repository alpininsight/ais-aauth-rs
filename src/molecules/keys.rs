//! Signing and verifying keys for Ed25519, ES256 and ES384.
//!
//! ECDSA signatures are always the fixed-size `r || s` form (64 bytes for
//! ES256, 96 bytes for ES384), as RFC 9421 Section 3.3.4 and RFC 7518
//! Section 3.4 require. DER is neither produced nor accepted.

use crate::atoms::encoding::{b64url_decode, b64url_encode};
use crate::atoms::error::{Error, ErrorCode, Result};
use crate::molecules::jwk::Jwk;
use ed25519_dalek as ed;
use p256::ecdsa as es;
use p384::ecdsa as es384;
use std::fmt;

/// Supported signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// Ed25519 (RFC 8032), JOSE name `Ed25519` (RFC 9864), HTTP signature name `ed25519`.
    Ed25519,
    /// ECDSA with P-256 and SHA-256, JOSE name `ES256`, HTTP signature name `ecdsa-p256-sha256`.
    Es256,
    /// ECDSA with P-384 and SHA-384, JOSE name `ES384`, HTTP signature name `ecdsa-p384-sha384`.
    Es384,
}

impl Algorithm {
    /// All supported algorithms, in order of preference.
    pub const ALL: [Self; 3] = [Self::Ed25519, Self::Es256, Self::Es384];

    /// The fully specified JOSE algorithm name.
    pub const fn jws_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
        }
    }

    /// Parse a JOSE algorithm name. `EdDSA` and `none` are not accepted.
    pub fn from_jws_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.jws_name() == name)
    }

    /// The RFC 9421 algorithm name.
    pub const fn http_signature_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Es256 => "ecdsa-p256-sha256",
            Self::Es384 => "ecdsa-p384-sha384",
        }
    }

    /// Parse an RFC 9421 algorithm name.
    pub fn from_http_signature_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|a| a.http_signature_name() == name)
    }

    /// The JWK `kty` and `crv` that belong to the algorithm.
    pub const fn key_type(self) -> (&'static str, &'static str) {
        match self {
            Self::Ed25519 => ("OKP", "Ed25519"),
            Self::Es256 => ("EC", "P-256"),
            Self::Es384 => ("EC", "P-384"),
        }
    }

    /// Size in bytes of a public coordinate (and of a private scalar or seed).
    const fn field_size(self) -> usize {
        match self {
            Self::Ed25519 | Self::Es256 => 32,
            Self::Es384 => 48,
        }
    }
}

fn bad_key() -> Error {
    Error::new(ErrorCode::InvalidKey, "invalid key material")
}

fn decode_fixed(value: Option<&str>, len: usize) -> Result<Vec<u8>> {
    let bytes = value.and_then(b64url_decode).ok_or_else(bad_key)?;
    if bytes.len() == len {
        Ok(bytes)
    } else {
        Err(bad_key())
    }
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
    /// P-384 public key.
    Es384(es384::VerifyingKey),
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VerifyingKey")
            .field(&self.algorithm())
            .field(&self.to_jwk().kid)
            .finish()
    }
}

fn sec1(alg: Algorithm, jwk: &Jwk) -> Result<Vec<u8>> {
    let x = decode_fixed(jwk.x.as_deref(), alg.field_size())?;
    let y = decode_fixed(jwk.y.as_deref(), alg.field_size())?;
    let mut out = Vec::with_capacity(1 + 2 * alg.field_size());
    out.push(0x04);
    out.extend_from_slice(&x);
    out.extend_from_slice(&y);
    Ok(out)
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
                let x = decode_fixed(jwk.x.as_deref(), 32)?;
                let x = <[u8; 32]>::try_from(x.as_slice()).map_err(|_| bad_key())?;
                ed::VerifyingKey::from_bytes(&x)
                    .map(Self::Ed25519)
                    .map_err(|_| bad_key())
            }
            Algorithm::Es256 => es::VerifyingKey::from_sec1_bytes(&sec1(alg, jwk)?)
                .map(Self::Es256)
                .map_err(|_| bad_key()),
            Algorithm::Es384 => es384::VerifyingKey::from_sec1_bytes(&sec1(alg, jwk)?)
                .map(Self::Es384)
                .map_err(|_| bad_key()),
        }
    }

    /// The algorithm of this key.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ed25519(_) => Algorithm::Ed25519,
            Self::Es256(_) => Algorithm::Es256,
            Self::Es384(_) => Algorithm::Es384,
        }
    }

    /// The public JWK with `alg`, `use` and `kid` set; `kid` is the RFC 7638 thumbprint.
    pub fn to_jwk(&self) -> Jwk {
        let ec = |crv: &str, x: Option<Vec<u8>>, y: Option<Vec<u8>>| Jwk {
            kty: "EC".into(),
            crv: Some(crv.into()),
            x: x.map(|v| b64url_encode(&v)),
            y: y.map(|v| b64url_encode(&v)),
            ..Jwk::default()
        };
        let mut jwk = match self {
            Self::Ed25519(k) => Jwk {
                kty: "OKP".into(),
                crv: Some("Ed25519".into()),
                x: Some(b64url_encode(k.as_bytes())),
                ..Jwk::default()
            },
            Self::Es256(k) => {
                let p = k.to_sec1_point(false);
                ec(
                    "P-256",
                    p.x().map(|v| v.to_vec()),
                    p.y().map(|v| v.to_vec()),
                )
            }
            Self::Es384(k) => {
                let p = k.to_sec1_point(false);
                ec(
                    "P-384",
                    p.x().map(|v| v.to_vec()),
                    p.y().map(|v| v.to_vec()),
                )
            }
        };
        jwk.alg = Some(self.algorithm().jws_name().into());
        jwk.key_use = Some("sig".into());
        jwk.kid = jwk.thumbprint().ok();
        jwk
    }

    /// Verify a signature. ECDSA signatures must be fixed-size `r || s`.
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
            Self::Es384(k) => {
                use es384::signature::Verifier as _;
                if signature.len() != 96 {
                    return Err(fail());
                }
                let sig = es384::Signature::from_slice(signature).map_err(|_| fail())?;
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
    /// P-384 private key.
    Es384(es384::SigningKey),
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

    /// A P-384 key from its 48-byte big-endian scalar.
    pub fn from_p384_scalar(scalar: &[u8]) -> Result<Self> {
        if scalar.len() != 48 {
            return Err(bad_key());
        }
        es384::SigningKey::from_slice(scalar)
            .map(Self::Es384)
            .map_err(|_| bad_key())
    }

    /// A new random key from the operating system's random number generator.
    ///
    /// Available with the default `getrandom` feature.
    #[cfg(feature = "getrandom")]
    pub fn generate(alg: Algorithm) -> Result<Self> {
        let rng_error = || Error::new(ErrorCode::InvalidKey, "random number generator failed");
        let mut secret = zeroize::Zeroizing::new(vec![0u8; alg.field_size()]);
        // A random scalar is outside the curve order with negligible
        // probability; retry a few times instead of reducing it, so the
        // distribution stays uniform.
        for _ in 0..16 {
            getrandom::fill(secret.as_mut_slice()).map_err(|_| rng_error())?;
            let key = match alg {
                Algorithm::Ed25519 => {
                    let seed = <[u8; 32]>::try_from(secret.as_slice()).map_err(|_| rng_error())?;
                    Ok(Self::from_ed25519_seed(&seed))
                }
                Algorithm::Es256 => Self::from_p256_scalar(&secret),
                Algorithm::Es384 => Self::from_p384_scalar(&secret),
            };
            if let Ok(key) = key {
                return Ok(key);
            }
        }
        Err(rng_error())
    }

    /// Build from a private JWK (with `d`). The public members must match `d`.
    pub fn from_jwk(jwk: &Jwk) -> Result<Self> {
        let alg = validate_jwk(jwk, None)?;
        let d = zeroize::Zeroizing::new(
            jwk.d
                .as_deref()
                .and_then(b64url_decode)
                .ok_or_else(bad_key)?,
        );
        let key = match alg {
            Algorithm::Ed25519 => {
                let seed = <[u8; 32]>::try_from(d.as_slice()).map_err(|_| bad_key())?;
                Self::from_ed25519_seed(&seed)
            }
            Algorithm::Es256 => Self::from_p256_scalar(&d)?,
            Algorithm::Es384 => Self::from_p384_scalar(&d)?,
        };
        if key.verifying_key().to_jwk().thumbprint()? != jwk.thumbprint()? {
            return Err(Error::new(
                ErrorCode::InvalidKey,
                "private key does not match public members",
            ));
        }
        Ok(key)
    }

    /// The private JWK (with `d`, `alg`, `use` and the thumbprint `kid`).
    /// Handle the result like the key itself; its `Debug` output hides `d`.
    pub fn to_private_jwk(&self) -> Jwk {
        let d = match self {
            Self::Ed25519(k) => b64url_encode(k.as_bytes()),
            Self::Es256(k) => b64url_encode(k.to_bytes().as_slice()),
            Self::Es384(k) => b64url_encode(k.to_bytes().as_slice()),
        };
        Jwk {
            d: Some(d),
            ..self.public_jwk()
        }
    }

    /// The algorithm of this key.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ed25519(_) => Algorithm::Ed25519,
            Self::Es256(_) => Algorithm::Es256,
            Self::Es384(_) => Algorithm::Es384,
        }
    }

    /// The matching public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        match self {
            Self::Ed25519(k) => VerifyingKey::Ed25519(k.verifying_key()),
            Self::Es256(k) => VerifyingKey::Es256(*k.verifying_key()),
            Self::Es384(k) => VerifyingKey::Es384(*k.verifying_key()),
        }
    }

    /// The public JWK (see [`VerifyingKey::to_jwk`]).
    pub fn public_jwk(&self) -> Jwk {
        self.verifying_key().to_jwk()
    }

    /// Sign a message. ECDSA uses deterministic nonces (RFC 6979) and
    /// returns fixed-size `r || s`.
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
            Self::Es384(k) => {
                use es384::signature::Signer as _;
                let sig: es384::Signature = k.sign(message);
                sig.to_bytes().to_vec()
            }
        }
    }
}
