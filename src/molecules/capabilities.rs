//! The `AAuth-Capabilities` request header and the resource `access_mode`
//! (draft-hardt-oauth-aauth-protocol-11).

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::sfv::{BareItem, Item, Member, is_token, parse_list, serialize_list};

/// The request header name.
pub const AAUTH_CAPABILITIES: &str = "AAuth-Capabilities";

/// The capability values of draft -11.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    /// The agent can send the person to an interaction URL.
    Interaction,
    /// The agent can answer clarification questions.
    Clarification,
    /// The agent can handle payment.
    Payment,
}

impl Capability {
    /// All values.
    pub const ALL: [Self; 3] = [Self::Interaction, Self::Clarification, Self::Payment];

    /// The wire value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interaction => "interaction",
            Self::Clarification => "clarification",
            Self::Payment => "payment",
        }
    }

    /// Parse a wire value.
    pub fn from_wire(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == value)
    }
}

/// Serialize an RFC 8941 List of Tokens. Values are not filtered (a newer
/// capability may be passed through), but each must be a valid Token.
pub fn build_capabilities_header<S: AsRef<str>>(capabilities: &[S]) -> Result<String> {
    let mut list = Vec::new();
    for c in capabilities {
        let c = c.as_ref().trim();
        if c.is_empty() {
            continue;
        }
        if !is_token(c) {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                format!("capability {c:?} is not a token"),
            ));
        }
        list.push(Member::Item(Item::new(BareItem::Token(c.into()))));
    }
    Ok(serialize_list(&list))
}

/// Parse `AAuth-Capabilities`. Unknown values are dropped and a malformed
/// header counts as empty ("recipients MUST ignore unrecognized capability
/// values"). An absent header means no capabilities.
pub fn parse_capabilities_header(value: &str) -> Vec<Capability> {
    let Ok(list) = parse_list(value.trim()) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|m| match m {
            Member::Item(item) => match &item.bare_item {
                BareItem::Token(t) | BareItem::String(t) => Capability::from_wire(t),
                _ => None,
            },
            Member::InnerList(_) => None,
        })
        .collect()
}

/// The `access_mode` values a resource can declare in its metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessMode {
    /// Agent token only.
    AgentToken,
    /// A person token from the agent's person server.
    PersonToken,
    /// A resource session token (`AAuth-Access`).
    SessionToken,
    /// An auth token from the resource-token exchange.
    AuthToken,
    /// A per-call grant, ending in an auth token.
    PerCall,
}

impl AccessMode {
    /// All values.
    pub const ALL: [Self; 5] = [
        Self::AgentToken,
        Self::PersonToken,
        Self::SessionToken,
        Self::AuthToken,
        Self::PerCall,
    ];

    /// The wire value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentToken => "agent-token",
            Self::PersonToken => "person-token",
            Self::SessionToken => "session-token",
            Self::AuthToken => "auth-token",
            Self::PerCall => "per-call",
        }
    }

    /// Parse a wire value (surrounding whitespace is ignored).
    pub fn from_wire(value: &str) -> Option<Self> {
        let value = value.trim();
        Self::ALL.into_iter().find(|m| m.as_str() == value)
    }

    /// True if the mode needs a person server (`ps` claim in the agent token).
    pub const fn needs_person_server(self) -> bool {
        matches!(self, Self::PersonToken | Self::AuthToken | Self::PerCall)
    }
}

/// What an agent can do with a resource's declared `access_mode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessModePlan {
    /// No or an unknown `access_mode`: follow the challenges.
    Undeclared,
    /// The agent can satisfy the mode.
    Satisfiable(AccessMode),
    /// The agent cannot satisfy the mode, with the reason.
    Unsatisfiable(AccessMode, &'static str),
}

/// Plan for a declared `access_mode`, given whether the agent token
/// carries a `ps` claim.
pub fn plan_access_mode(declared: Option<&str>, has_person_server: bool) -> AccessModePlan {
    let Some(mode) = declared.and_then(AccessMode::from_wire) else {
        return AccessModePlan::Undeclared;
    };
    if mode.needs_person_server() && !has_person_server {
        return AccessModePlan::Unsatisfiable(
            mode,
            "the agent token carries no ps claim, so there is no person server to obtain the token from",
        );
    }
    AccessModePlan::Satisfiable(mode)
}
