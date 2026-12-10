//! Deferred (202) responses and token endpoint request modes
//! (draft-hardt-oauth-aauth-protocol-11, deferred responses and the
//! person server token endpoint).

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::molecules::requirement::{AAUTH_REQUIREMENT, AAuthChallenge};
use crate::molecules::response::HttpResponse;
use serde_json::{Map, Value};

/// The `status` of a pending body. Unknown values count as `pending`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingStatus {
    /// `pending`.
    Pending,
    /// `interacting`: the person reached the interaction endpoint.
    Interacting,
}

impl PendingStatus {
    /// The wire value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Interacting => "interacting",
        }
    }

    /// Parse a wire value; anything unknown is `Pending`.
    pub fn from_wire(value: Option<&str>) -> Self {
        if value == Some("interacting") {
            Self::Interacting
        } else {
            Self::Pending
        }
    }
}

/// The body of a 202 pending response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingBody {
    /// `status`; `None` is `pending`.
    pub status: Option<PendingStatus>,
    /// `location`, echoing the `Location` header.
    pub location: String,
    /// `requirement` (mirrors the header).
    pub requirement: Option<String>,
    /// `code` (mirrors the header).
    pub code: Option<String>,
    /// `clarification`: a question for the agent.
    pub clarification: Option<String>,
    /// `required_claims`.
    pub required_claims: Vec<String>,
    /// `timeout` for a clarification, in seconds.
    pub timeout: Option<i64>,
    /// `options` for a clarification.
    pub options: Vec<String>,
}

impl PendingBody {
    /// A `pending` body for `location`.
    pub fn new(location: &str) -> Self {
        Self {
            location: location.into(),
            ..Self::default()
        }
    }

    /// The JSON object.
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert(
            "status".into(),
            self.status
                .unwrap_or(PendingStatus::Pending)
                .as_str()
                .into(),
        );
        m.insert("location".into(), self.location.clone().into());
        for (k, v) in [
            ("requirement", &self.requirement),
            ("code", &self.code),
            ("clarification", &self.clarification),
        ] {
            if let Some(v) = v {
                m.insert(k.into(), v.clone().into());
            }
        }
        if !self.required_claims.is_empty() {
            m.insert(
                "required_claims".into(),
                self.required_claims.clone().into(),
            );
        }
        if let Some(t) = self.timeout {
            m.insert("timeout".into(), t.into());
        }
        if !self.options.is_empty() {
            m.insert("options".into(), self.options.clone().into());
        }
        Value::Object(m)
    }

    /// Read a pending body. `requirement` also accepts the older `require`.
    pub fn from_value(value: &Value) -> Self {
        let s = |k: &str| value.get(k).and_then(Value::as_str).map(String::from);
        let list = |k: &str| {
            value
                .get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        Self {
            status: Some(PendingStatus::from_wire(
                value.get("status").and_then(Value::as_str),
            )),
            location: s("location").unwrap_or_default(),
            requirement: s("requirement").or_else(|| s("require")),
            code: s("code"),
            clarification: s("clarification"),
            required_claims: list("required_claims"),
            timeout: value.get("timeout").and_then(Value::as_i64),
            options: list("options"),
        }
    }
}

/// A 202 response: `Location`, `Retry-After`, `Cache-Control: no-store`,
/// the JSON body, and `AAuth-Requirement` when `challenge` is given (it
/// must be a deferred requirement: approval, interaction, clarification
/// or claims).
pub fn pending_response(
    body: &PendingBody,
    retry_after: u64,
    challenge: Option<&AAuthChallenge>,
) -> Result<HttpResponse> {
    let mut response = HttpResponse::new(202)
        .with_header("Location", body.location.clone())
        .with_header("Retry-After", retry_after.to_string())
        .with_header("Cache-Control", "no-store")
        .with_json(&body.to_value());
    if let Some(c) = challenge {
        if c.requirement.status() != 202 {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                "a pending response carries a deferred requirement",
            ));
        }
        response = response.with_header(AAUTH_REQUIREMENT, c.to_header()?);
    }
    Ok(response)
}

/// The 200 body `{"auth_token", "expires_in"}`.
pub fn token_success_body(auth_token: &str, expires_in: i64) -> Value {
    serde_json::json!({ "auth_token": auth_token, "expires_in": expires_in })
}

/// A terminal polling error body `{"error", "detail"?}`.
pub fn polling_error_body(error: ErrorCode, detail: Option<&str>) -> Value {
    let mut m = Map::new();
    m.insert("error".into(), error.as_str().into());
    if let Some(d) = detail {
        m.insert("detail".into(), d.into());
    }
    Value::Object(m)
}

/// The mode of a person server token endpoint request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRequestMode {
    /// `resource_token`: access to a resource.
    ResourceAccess,
    /// `scope` without `resource_token`: the agent's own access.
    SelfAccess,
    /// `resource_token` plus `upstream_token`: call chaining.
    CallChaining,
    /// `auth_token`: refresh.
    TokenRefresh,
}

/// Detect the mode from the request parameters. Members that are absent,
/// `null`, empty strings or `false` count as missing. Anything else is
/// `invalid_request`.
pub fn detect_token_request_mode(params: &Map<String, Value>) -> Result<TokenRequestMode> {
    let has = |k: &str| match params.get(k) {
        None | Some(Value::Null | Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    };
    Ok(if has("auth_token") {
        TokenRequestMode::TokenRefresh
    } else if has("resource_token") && has("upstream_token") {
        TokenRequestMode::CallChaining
    } else if has("resource_token") {
        TokenRequestMode::ResourceAccess
    } else if has("scope") {
        TokenRequestMode::SelfAccess
    } else {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            "request parameters match no token endpoint mode",
        ));
    })
}
