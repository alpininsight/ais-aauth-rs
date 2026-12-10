//! Server metadata documents (draft-hardt-oauth-aauth-protocol-11):
//! `/.well-known/aauth-agent.json`, `aauth-resource.json`,
//! `aauth-person.json` and `aauth-access.json`.

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::identifiers::{is_endpoint_url, is_https_url, is_server_identifier};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// The kind of server a metadata document describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetadataKind {
    /// An agent server (`aauth-agent.json`).
    Agent,
    /// A resource (`aauth-resource.json`).
    Resource,
    /// A person server (`aauth-person.json`).
    PersonServer,
    /// An access server (`aauth-access.json`).
    AccessServer,
}

impl MetadataKind {
    /// The well-known document name, used as `dwk`.
    pub const fn dwk(self) -> &'static str {
        match self {
            Self::Agent => "aauth-agent.json",
            Self::Resource => "aauth-resource.json",
            Self::PersonServer => "aauth-person.json",
            Self::AccessServer => "aauth-access.json",
        }
    }

    /// The kind for a `dwk` value.
    pub fn from_dwk(dwk: &str) -> Option<Self> {
        [
            Self::Agent,
            Self::Resource,
            Self::PersonServer,
            Self::AccessServer,
        ]
        .into_iter()
        .find(|k| k.dwk() == dwk)
    }

    /// Members the document must have.
    pub const fn required(self) -> &'static [&'static str] {
        match self {
            Self::Agent => &["jwks_uri"],
            Self::Resource => &[],
            Self::PersonServer => &["jwks_uri", "auth_token_endpoint", "person_token_endpoint"],
            Self::AccessServer => &["jwks_uri", "auth_token_endpoint"],
        }
    }
}

/// `{issuer}/.well-known/{dwk}`.
pub fn metadata_url(issuer: &str, dwk: &str) -> String {
    format!("{issuer}/.well-known/{dwk}")
}

/// The issuer of a well-known metadata URL.
pub fn issuer_from_metadata_url(url: &str) -> Result<&str> {
    let bad = || {
        Error::new(
            ErrorCode::InvalidMetadata,
            "expected a well-known metadata URL",
        )
    };
    let (issuer, suffix) = url.split_once("/.well-known/").ok_or_else(bad)?;
    if suffix.is_empty() || suffix.contains(['/', '?', '#']) || !is_server_identifier(issuer) {
        return Err(bad());
    }
    Ok(issuer)
}

/// A metadata document. Members this crate does not model are kept in
/// `extra`. All members are optional in the type; [`Metadata::validate`]
/// checks what a kind requires.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Metadata {
    /// The server identifier.
    pub issuer: String,
    /// The JWK Set URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Documentation URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documentation_uri: Option<String>,
    /// Logo URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    /// Logo URL for dark backgrounds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_dark_uri: Option<String>,
    /// Accepted HTTP signature algorithms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_signature_algs: Option<Vec<String>>,
    /// Terms of service URL (agents).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tos_uri: Option<String>,
    /// Policy URL (agents).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_uri: Option<String>,
    /// Callback endpoint (agents).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback_endpoint: Option<String>,
    /// Whether localhost callbacks are allowed (agents).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub localhost_callback_allowed: Option<bool>,
    /// Authorization endpoint (resources).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    /// Resource token endpoint (resources).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_token_endpoint: Option<String>,
    /// Interaction endpoint (resources, person servers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interaction_endpoint: Option<String>,
    /// Scope descriptions (resources).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_descriptions: Option<BTreeMap<String, String>>,
    /// Components every request must also cover (resources).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional_signature_components: Option<Vec<String>>,
    /// Signature window in seconds (resources).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_window: Option<i64>,
    /// Declared access mode (resources), see [`crate::molecules::capabilities::AccessMode`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_mode: Option<String>,
    /// Auth token endpoint (person and access servers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_token_endpoint: Option<String>,
    /// Person token endpoint (person servers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub person_token_endpoint: Option<String>,
    /// Mission endpoint (person servers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mission_endpoint: Option<String>,
    /// Permission endpoint (person servers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_endpoint: Option<String>,
    /// Audit endpoint (person servers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_endpoint: Option<String>,
    /// Mission control endpoint (person servers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mission_control_endpoint: Option<String>,
    /// Revocation endpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    /// Supported scopes (person servers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes_supported: Option<Vec<String>>,
    /// Supported claims (person servers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claims_supported: Option<Vec<String>>,
    /// Other members.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidMetadata, message)
}

impl Metadata {
    /// A document with only `issuer` and `jwks_uri`.
    pub fn new(issuer: &str, jwks_uri: Option<&str>) -> Self {
        Self {
            issuer: issuer.into(),
            jwks_uri: jwks_uri.map(String::from),
            ..Self::default()
        }
    }

    /// Parse and validate a fetched document for `expected_issuer`.
    pub fn from_value(value: &Value, kind: MetadataKind, expected_issuer: &str) -> Result<Self> {
        if !value.get("issuer").is_some_and(Value::is_string) {
            return Err(invalid("metadata issuer is missing"));
        }
        let metadata: Self = serde_json::from_value(value.clone())
            .map_err(|e| invalid(format!("malformed metadata: {e}")))?;
        metadata.validate(kind, expected_issuer)?;
        Ok(metadata)
    }

    /// The JSON document.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Check the document: `issuer` equals `expected_issuer` and is a
    /// server identifier, the members `kind` requires are present, every
    /// `*_endpoint` is an HTTPS URL without query or fragment, and
    /// `jwks_uri` and the other `*_uri` members are HTTPS URLs.
    pub fn validate(&self, kind: MetadataKind, expected_issuer: &str) -> Result<()> {
        if !is_server_identifier(expected_issuer) {
            return Err(invalid("expected issuer is not a server identifier"));
        }
        if self.issuer != expected_issuer {
            return Err(invalid("metadata issuer mismatch"));
        }
        let value = self.to_value();
        let map = value
            .as_object()
            .ok_or_else(|| invalid("metadata is not an object"))?;
        for name in kind.required() {
            if !map.contains_key(*name) {
                return Err(invalid(format!("metadata missing {name}")));
            }
        }
        for (name, v) in map {
            let text = v.as_str();
            if name.ends_with("_endpoint") && !text.is_some_and(is_endpoint_url) {
                return Err(invalid(format!(
                    "{name} must be an https URL without query or fragment"
                )));
            }
            if name.ends_with("_uri") && !text.is_some_and(is_https_url) {
                return Err(invalid(format!("{name} must be an https URL")));
            }
        }
        Ok(())
    }

    /// A validated document of `kind`: [`Self::validate`] plus `Ok(self)`.
    pub fn checked(self, kind: MetadataKind) -> Result<Self> {
        let issuer = self.issuer.clone();
        self.validate(kind, &issuer)?;
        Ok(self)
    }
}
