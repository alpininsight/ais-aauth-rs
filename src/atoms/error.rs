//! Error type and the error codes used on the wire.

use std::fmt;

/// Error codes as used by AAuth, Signature-Key (`Signature-Error`) and the
/// aauth-go conformance vectors. Codes marked "library" are reported by this
/// crate and are not defined by the specifications.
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
    /// `revoked_jwt`: the token was revoked by its issuer.
    RevokedJwt,
    /// `clock_skew`: the signature or token was created in the future.
    ClockSkew,
    /// `invalid_request`: the request does not meet the requirements or is malformed.
    InvalidRequest,
    /// `insufficient_scope`: the token lacks a required scope.
    InsufficientScope,
    /// `invalid_agent_token`: the agent token is invalid.
    InvalidAgentToken,
    /// `expired_agent_token`: the agent token has expired.
    ExpiredAgentToken,
    /// `invalid_auth_token`: the auth token is invalid.
    InvalidAuthToken,
    /// `invalid_resource_token`: the resource token is invalid or not bound to the presented token.
    InvalidResourceToken,
    /// `expired_resource_token`: the resource token has expired.
    ExpiredResourceToken,
    /// `revoked_resource_token`: the resource token was revoked.
    RevokedResourceToken,
    /// `invalid_presented_token`: the person or auth token presented to the resource is invalid.
    InvalidPresentedToken,
    /// `expired_presented_token`: the presented token has expired.
    ExpiredPresentedToken,
    /// `revoked_presented_token`: the presented token was revoked.
    RevokedPresentedToken,
    /// `invalid_subagent_token`: the sub-agent token is not bound to its parent.
    InvalidSubagentToken,
    /// `invalid_upstream_token`: the upstream token (call chaining) is invalid.
    InvalidUpstreamToken,
    /// `expired_upstream_token`: the upstream token has expired.
    ExpiredUpstreamToken,
    /// `revoked_upstream_token`: the upstream token was revoked.
    RevokedUpstreamToken,
    /// `mission_terminated`: the mission is no longer active.
    MissionTerminated,
    /// `unsupported_iss`: revocations from this issuer are not accepted.
    UnsupportedIss,
    /// `revocation_unsupported`: the recipient does not support revocation.
    RevocationUnsupported,
    /// `revocation_unavailable`: the revocation could not be delivered.
    RevocationUnavailable,
    /// `interaction_required`: the person must interact before the request can complete.
    InteractionRequired,
    /// `denied`: the person or server denied the request.
    Denied,
    /// `abandoned`: the person abandoned the interaction.
    Abandoned,
    /// `expired`: the pending request expired.
    Expired,
    /// `invalid_code`: the interaction code is unknown or used.
    InvalidCode,
    /// `slow_down`: the client polls too often.
    SlowDown,
    /// `server_error`: the server failed.
    ServerError,
    /// `unsupported_requirement`: library: the `AAuth-Requirement` value is not recognized and must not be treated as satisfiable.
    UnsupportedRequirement,
    /// `invalid_metadata`: library: a metadata document is malformed or names another issuer.
    InvalidMetadata,
    /// `invalid_response`: library: a server response is malformed (for example a foreign `Location`).
    InvalidResponse,
    /// `max_polls_exceeded`: library: polling a pending request exceeded the limit.
    MaxPollsExceeded,
    /// `unexpected_status`: library: a server answered with an unexpected HTTP status.
    UnexpectedStatus,
}

impl ErrorCode {
    /// All codes.
    pub const ALL: &'static [Self] = &[
        Self::InvalidSignature,
        Self::InvalidInput,
        Self::UnsupportedScheme,
        Self::UnsupportedAlgorithm,
        Self::InvalidKey,
        Self::UnknownKey,
        Self::InvalidJwt,
        Self::ExpiredJwt,
        Self::RevokedJwt,
        Self::ClockSkew,
        Self::InvalidRequest,
        Self::InsufficientScope,
        Self::InvalidAgentToken,
        Self::ExpiredAgentToken,
        Self::InvalidAuthToken,
        Self::InvalidResourceToken,
        Self::ExpiredResourceToken,
        Self::RevokedResourceToken,
        Self::InvalidPresentedToken,
        Self::ExpiredPresentedToken,
        Self::RevokedPresentedToken,
        Self::InvalidSubagentToken,
        Self::InvalidUpstreamToken,
        Self::ExpiredUpstreamToken,
        Self::RevokedUpstreamToken,
        Self::MissionTerminated,
        Self::UnsupportedIss,
        Self::RevocationUnsupported,
        Self::RevocationUnavailable,
        Self::InteractionRequired,
        Self::Denied,
        Self::Abandoned,
        Self::Expired,
        Self::InvalidCode,
        Self::SlowDown,
        Self::ServerError,
        Self::UnsupportedRequirement,
        Self::InvalidMetadata,
        Self::InvalidResponse,
        Self::MaxPollsExceeded,
        Self::UnexpectedStatus,
    ];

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
            Self::RevokedJwt => "revoked_jwt",
            Self::ClockSkew => "clock_skew",
            Self::InvalidRequest => "invalid_request",
            Self::InsufficientScope => "insufficient_scope",
            Self::InvalidAgentToken => "invalid_agent_token",
            Self::ExpiredAgentToken => "expired_agent_token",
            Self::InvalidAuthToken => "invalid_auth_token",
            Self::InvalidResourceToken => "invalid_resource_token",
            Self::ExpiredResourceToken => "expired_resource_token",
            Self::RevokedResourceToken => "revoked_resource_token",
            Self::InvalidPresentedToken => "invalid_presented_token",
            Self::ExpiredPresentedToken => "expired_presented_token",
            Self::RevokedPresentedToken => "revoked_presented_token",
            Self::InvalidSubagentToken => "invalid_subagent_token",
            Self::InvalidUpstreamToken => "invalid_upstream_token",
            Self::ExpiredUpstreamToken => "expired_upstream_token",
            Self::RevokedUpstreamToken => "revoked_upstream_token",
            Self::MissionTerminated => "mission_terminated",
            Self::UnsupportedIss => "unsupported_iss",
            Self::RevocationUnsupported => "revocation_unsupported",
            Self::RevocationUnavailable => "revocation_unavailable",
            Self::InteractionRequired => "interaction_required",
            Self::Denied => "denied",
            Self::Abandoned => "abandoned",
            Self::Expired => "expired",
            Self::InvalidCode => "invalid_code",
            Self::SlowDown => "slow_down",
            Self::ServerError => "server_error",
            Self::UnsupportedRequirement => "unsupported_requirement",
            Self::InvalidMetadata => "invalid_metadata",
            Self::InvalidResponse => "invalid_response",
            Self::MaxPollsExceeded => "max_polls_exceeded",
            Self::UnexpectedStatus => "unexpected_status",
        }
    }

    /// Parse a wire error code.
    pub fn from_wire(code: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.as_str() == code)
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
