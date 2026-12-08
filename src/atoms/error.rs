//! Error type and the error codes used on the wire.

use std::fmt;

/// Error codes as used by AAuth and Signature-Key (`Signature-Error`) and
/// by the aauth-go conformance vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// `invalid_signature`: the HTTP signature or its headers are unusable or do not verify.
    InvalidSignature,
    /// `invalid_input`: required covered components are missing.
    InvalidInput,
    /// `unsupported_scheme`: the Signature-Key scheme is not accepted.
    UnsupportedScheme,
    /// `unsupported_algorithm`: the algorithm is missing or not supported.
    UnsupportedAlgorithm,
    /// `invalid_key`: the key is malformed or does not match.
    InvalidKey,
    /// `unknown_key`: no unique key was found for the issuer and `kid`.
    UnknownKey,
    /// `invalid_jwt`: the token is malformed or its claims are invalid.
    InvalidJwt,
    /// `expired_jwt`: the token has expired.
    ExpiredJwt,
    /// `clock_skew`: the signature was created in the future.
    ClockSkew,
    /// `invalid_request`: the request does not meet the resource's requirements.
    InvalidRequest,
    /// `insufficient_scope`: the token lacks a required scope.
    InsufficientScope,
}

impl ErrorCode {
    /// The error code as it appears on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSignature => "invalid_signature",
            Self::InvalidInput => "invalid_input",
            Self::UnsupportedScheme => "unsupported_scheme",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::InvalidKey => "invalid_key",
            Self::UnknownKey => "unknown_key",
            Self::InvalidJwt => "invalid_jwt",
            Self::ExpiredJwt => "expired_jwt",
            Self::ClockSkew => "clock_skew",
            Self::InvalidRequest => "invalid_request",
            Self::InsufficientScope => "insufficient_scope",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An error with a wire error code and a human-readable message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct Error {
    code: ErrorCode,
    message: String,
}

impl Error {
    /// Create an error.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// The wire error code.
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// The human-readable message. Do not send it to untrusted peers if it
    /// could reveal internal details.
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;
