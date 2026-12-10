//! Challenges between resources and agents: reading the challenge of a
//! response (agent side) and building challenge and error responses
//! (resource side).

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::molecules::accept_signature::{
    ACCEPT_SIGNATURE, AcceptSignature, build_accept_signature, parse_accept_signature,
};
use crate::molecules::error_body::ErrorBody;
use crate::molecules::requirement::{AAUTH_REQUIREMENT, AAuthChallenge, parse_requirement_header};
use crate::molecules::response::HttpResponse;
use crate::molecules::signature_error::{SIGNATURE_ERROR, SignatureErrorHeader};

/// A challenge found in a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    /// An `AAuth-Requirement` header.
    Requirement(AAuthChallenge),
    /// An `Accept-Signature` header.
    AcceptSignature(Vec<AcceptSignature>),
}

/// Read the challenge of a response. `AAuth-Requirement` takes priority
/// over `Accept-Signature`. Returns `Ok(None)` if there is neither. The
/// deprecated `Signature-Requirement`, `AAuth` and `Agent-Auth` headers
/// are not read (removed in draft -11).
pub fn parse_challenge(response: &HttpResponse) -> Result<Option<Challenge>> {
    if let Some(value) = response.header(AAUTH_REQUIREMENT) {
        return parse_requirement_header(&value).map(|c| Some(Challenge::Requirement(c)));
    }
    if let Some(value) = response.header(ACCEPT_SIGNATURE) {
        return parse_accept_signature(&value).map(|a| Some(Challenge::AcceptSignature(a)));
    }
    Ok(None)
}

/// The resource token of an `auth-token` challenge, if the response has one.
pub fn extract_resource_token(response: &HttpResponse) -> Option<String> {
    match parse_challenge(response) {
        Ok(Some(Challenge::Requirement(c))) => c.resource_token,
        _ => None,
    }
}

/// A response with an `AAuth-Requirement` header and the status that
/// belongs to the requirement (401 or 202). Deferred (202) responses get
/// `Cache-Control: no-store`.
pub fn requirement_response(challenge: &AAuthChallenge) -> Result<HttpResponse> {
    let status = challenge.requirement.status();
    let mut response =
        HttpResponse::new(status).with_header(AAUTH_REQUIREMENT, challenge.to_header()?);
    if status == 202 {
        response = response.with_header("Cache-Control", "no-store");
    }
    Ok(response)
}

/// A 401 response asking for a signature with `Accept-Signature`.
pub fn accept_signature_response(members: &[AcceptSignature]) -> Result<HttpResponse> {
    Ok(HttpResponse::new(401).with_header(ACCEPT_SIGNATURE, build_accept_signature(members)?))
}

/// The error response for a verification error:
///
/// - signature-layer codes: 401 with `Signature-Error` (and
///   `required_input` for `invalid_input` when given);
/// - `insufficient_scope`: 403;
/// - everything else: 400.
///
/// The body is `{"error": code}`; the message is not included.
pub fn error_response(error: &Error, required_input: Option<&[&str]>) -> HttpResponse {
    let body = ErrorBody::from_error(error, false).to_value();
    if let Some(mut header) = SignatureErrorHeader::from_error(error) {
        if error.code() == ErrorCode::InvalidInput
            && let Some(r) = required_input
        {
            header = header.with_required_input(r);
        }
        let mut response = HttpResponse::new(401);
        if let Ok(value) = header.to_header() {
            response = response.with_header(SIGNATURE_ERROR, value);
        }
        return response.with_json(&body);
    }
    let status = if error.code() == ErrorCode::InsufficientScope {
        403
    } else {
        400
    };
    HttpResponse::new(status).with_json(&body)
}
