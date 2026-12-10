//! Mission approval bytes and lifecycle requests
//! (draft-hardt-oauth-aauth-protocol-11 missions).

use crate::atoms::encoding::{b64url_decode, b64url_encode};
use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::identifiers::is_endpoint_url;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

fn invalid(message: &str) -> Error {
    Error::new(ErrorCode::InvalidRequest, message)
}

/// Whether `value` is a base64url SHA-256 hash (43 characters).
pub fn is_mission_s256(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// `base64url(SHA-256(blob))`.
pub fn mission_s256(blob: &[u8]) -> String {
    b64url_encode(&Sha256::digest(blob))
}

fn check_mission(mission: &Map<String, Value>) -> Result<()> {
    if mission.contains_key("approver") || mission.contains_key("capabilities") {
        return Err(invalid("mission must not contain approver or capabilities"));
    }
    Ok(())
}

/// A mission approval response: `{s256, mission, capabilities?, person_tokens?}`
/// with `mission` the base64url of the compact JSON blob and `s256` its
/// hash. The blob is what is hashed; verifiers hash the bytes they
/// receive, so member order does not need to match other libraries.
pub fn build_mission_approval(
    mission: &Map<String, Value>,
    capabilities: Option<Value>,
    person_tokens: Option<Value>,
) -> Result<Map<String, Value>> {
    check_mission(mission)?;
    let blob = serde_json::to_vec(mission).map_err(|_| invalid("mission is not serialisable"))?;
    let mut result = Map::new();
    result.insert("s256".into(), mission_s256(&blob).into());
    result.insert("mission".into(), b64url_encode(&blob).into());
    if let Some(c) = capabilities {
        result.insert("capabilities".into(), c);
    }
    if let Some(p) = person_tokens {
        result.insert("person_tokens".into(), p);
    }
    Ok(result)
}

/// A parsed mission approval.
#[derive(Debug, Clone, PartialEq)]
pub struct MissionApproval {
    /// The verified hash.
    pub mission_s256: String,
    /// The mission object.
    pub mission: Map<String, Value>,
    /// The exact blob that was hashed.
    pub blob: Vec<u8>,
    /// `capabilities` (empty list when absent).
    pub capabilities: Value,
    /// `person_tokens` (empty object when absent).
    pub person_tokens: Value,
}

/// Parse a mission approval and check that `s256` is the hash of the
/// decoded blob (constant time). Errors are `invalid_request`.
pub fn parse_mission_approval(response: &Map<String, Value>) -> Result<MissionApproval> {
    let bad = || invalid("invalid mission approval or hash");
    let s256 = response
        .get("s256")
        .and_then(Value::as_str)
        .filter(|s| is_mission_s256(s))
        .ok_or_else(bad)?;
    let blob = response
        .get("mission")
        .and_then(Value::as_str)
        .and_then(b64url_decode)
        .ok_or_else(bad)?;
    let digest = mission_s256(&blob);
    let same = digest.len() == s256.len()
        && digest
            .bytes()
            .zip(s256.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    if !same {
        return Err(bad());
    }
    let mission = crate::atoms::json::parse_object(&blob).ok_or_else(bad)?;
    check_mission(&mission).map_err(|_| bad())?;
    Ok(MissionApproval {
        mission_s256: digest,
        mission,
        blob,
        capabilities: response
            .get("capabilities")
            .cloned()
            .unwrap_or(Value::Array(Vec::new())),
        person_tokens: response
            .get("person_tokens")
            .cloned()
            .unwrap_or(Value::Object(Map::new())),
    })
}

/// A mission lifecycle action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissionAction {
    /// `update`.
    Update,
    /// `completion`.
    Completion,
}

impl MissionAction {
    /// The wire value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Update => "update",
            Self::Completion => "completion",
        }
    }
}

/// The URL (`{mission_endpoint}/{s256}`) and JSON body for a mission
/// lifecycle request; `params` are copied and `action` is set.
pub fn mission_request(
    mission_endpoint: &str,
    mission_s256: &str,
    action: MissionAction,
    params: Map<String, Value>,
) -> Result<(String, Map<String, Value>)> {
    if !is_endpoint_url(mission_endpoint) {
        return Err(invalid("mission endpoint is not an https endpoint URL"));
    }
    if !is_mission_s256(mission_s256) {
        return Err(invalid("invalid mission_s256"));
    }
    let mut body = params;
    body.insert("action".into(), action.as_str().into());
    Ok((
        format!(
            "{}/{}",
            mission_endpoint.trim_end_matches('/'),
            mission_s256
        ),
        body,
    ))
}
