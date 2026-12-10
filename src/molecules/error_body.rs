//! AAuth error response bodies: `{"error": "...", "detail": "..."}`.

use crate::atoms::error::{Error, ErrorCode};
use serde_json::{Map, Value};

/// An AAuth error body.
#[derive(Debug, Clone, PartialEq)]
pub struct ErrorBody {
    /// The error code.
    pub error: String,
    /// Human-readable detail.
    pub detail: Option<String>,
    /// Extra members.
    pub extra: Map<String, Value>,
}

impl ErrorBody {
    /// A body with an error code.
    pub fn new(error: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            detail: None,
            extra: Map::new(),
        }
    }

    /// The body for an error. The message is included as `detail` only when
    /// `include_detail` is set, because it may reveal internal details.
    pub fn from_error(error: &Error, include_detail: bool) -> Self {
        Self {
            detail: include_detail.then(|| error.message().to_owned()),
            ..Self::new(error.code().as_str())
        }
    }

    /// Add a detail.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// The JSON value.
    pub fn to_value(&self) -> Value {
        let mut map = self.extra.clone();
        map.insert("error".into(), self.error.clone().into());
        if let Some(d) = &self.detail {
            map.insert("detail".into(), d.clone().into());
        }
        Value::Object(map)
    }

    /// Read a body; `error_description` is accepted as `detail`.
    pub fn from_value(value: &Value) -> Option<Self> {
        let map = value.as_object()?;
        let error = map.get("error")?.as_str()?.to_owned();
        let detail = map
            .get("detail")
            .or_else(|| map.get("error_description"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let extra = map
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "error" | "detail" | "error_description"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Some(Self {
            error,
            detail,
            extra,
        })
    }

    /// The error code if it is one this crate knows.
    pub fn code(&self) -> Option<ErrorCode> {
        ErrorCode::from_wire(&self.error)
    }
}
