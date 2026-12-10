//! The `AAuth-Requirement` response header
//! (draft-hardt-oauth-aauth-protocol-11, Requirement Values).
//!
//! The header is an RFC 8941 Dictionary with a `requirement` member whose
//! value is a Token and whose parameters carry the data, for example
//! `requirement=auth-token;resource-token="eyJ..."`.

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::sfv::{BareItem, Dictionary, Item, Member, parse_dictionary};

/// The response header name.
pub const AAUTH_REQUIREMENT: &str = "AAuth-Requirement";

/// The requirement values of draft -11. The value space is an extension
/// point; values outside this list are not recognized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Requirement {
    /// `agent-token`: sign with an agent token.
    AgentToken,
    /// `person-token`: sign with a person token.
    PersonToken,
    /// `auth-token`: exchange the resource token for an auth token.
    AuthToken,
    /// `approval`: wait for approval (202).
    Approval,
    /// `interaction`: the person must interact, with a code (202).
    Interaction,
    /// `clarification`: the body carries a question (202).
    Clarification,
    /// `claims`: the body names the required claims (202).
    Claims,
}

impl Requirement {
    /// All values.
    pub const ALL: [Self; 7] = [
        Self::AgentToken,
        Self::PersonToken,
        Self::AuthToken,
        Self::Approval,
        Self::Interaction,
        Self::Clarification,
        Self::Claims,
    ];

    /// The wire value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentToken => "agent-token",
            Self::PersonToken => "person-token",
            Self::AuthToken => "auth-token",
            Self::Approval => "approval",
            Self::Interaction => "interaction",
            Self::Clarification => "clarification",
            Self::Claims => "claims",
        }
    }

    /// Parse a wire value.
    pub fn from_wire(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == value)
    }

    /// The HTTP status that goes with the requirement: 401 for the token
    /// requirements, 202 for the deferred ones.
    pub const fn status(self) -> u16 {
        match self {
            Self::AgentToken | Self::PersonToken | Self::AuthToken => 401,
            Self::Approval | Self::Interaction | Self::Clarification | Self::Claims => 202,
        }
    }
}

/// A parsed `AAuth-Requirement` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AAuthChallenge {
    /// The requirement.
    pub requirement: Requirement,
    /// The resource token; required for `auth-token`.
    pub resource_token: Option<String>,
    /// Optional with `interaction`. When absent the agent composes
    /// `{interaction_endpoint}?code=...` from the issuer's metadata.
    pub url: Option<String>,
    /// The interaction code; required for `interaction`.
    pub code: Option<String>,
}

impl AAuthChallenge {
    /// A challenge without parameters.
    pub fn new(requirement: Requirement) -> Self {
        Self {
            requirement,
            resource_token: None,
            url: None,
            code: None,
        }
    }

    /// `requirement=auth-token;resource-token="..."`.
    pub fn auth_token(resource_token: &str) -> Self {
        Self {
            resource_token: Some(resource_token.into()),
            ..Self::new(Requirement::AuthToken)
        }
    }

    /// `requirement=interaction;code="..."` (and `url` if given).
    pub fn interaction(code: &str, url: Option<&str>) -> Self {
        Self {
            code: Some(code.into()),
            url: url.map(String::from),
            ..Self::new(Requirement::Interaction)
        }
    }

    fn check(&self) -> Result<()> {
        let missing = |m: &str| Err(Error::new(ErrorCode::InvalidRequest, m));
        match self.requirement {
            Requirement::AuthToken if self.resource_token.as_deref().is_none_or(str::is_empty) => {
                missing("requirement=auth-token requires a resource-token")
            }
            Requirement::Interaction if self.code.as_deref().is_none_or(str::is_empty) => {
                missing("requirement=interaction requires a code")
            }
            _ => Ok(()),
        }
    }

    /// Serialize as an RFC 8941 Dictionary. Fails if a required parameter
    /// is missing or a value cannot be a String.
    pub fn to_header(&self) -> Result<String> {
        self.check()?;
        let mut item = Item::new(BareItem::Token(self.requirement.as_str().into()));
        for (name, value) in [
            ("resource-token", &self.resource_token),
            ("url", &self.url),
            ("code", &self.code),
        ] {
            if let Some(v) = value {
                if !crate::atoms::sfv::is_sf_string(v) {
                    return Err(Error::new(
                        ErrorCode::InvalidRequest,
                        format!("{name} is not a valid structured field string"),
                    ));
                }
                item.params.insert(name, BareItem::String(v.clone()));
            }
        }
        let mut dict = Dictionary::default();
        dict.insert("requirement", Member::Item(item));
        Ok(dict.serialize())
    }
}

/// Parse an `AAuth-Requirement` value. Unknown members and parameters are
/// ignored. Errors: `unsupported_requirement` for an unrecognized value
/// (the response must not be treated as satisfiable), `invalid_request`
/// for an empty or malformed header, a missing `requirement` member, or a
/// missing required parameter.
pub fn parse_requirement_header(value: &str) -> Result<AAuthChallenge> {
    let bad = |m: &str| Error::new(ErrorCode::InvalidRequest, m);
    // obs-fold: unfold line breaks followed by whitespace, nothing else.
    let unfolded = unfold(value);
    let unfolded = unfolded.trim();
    if unfolded.is_empty() {
        return Err(bad("empty AAuth-Requirement header"));
    }
    let dict = parse_dictionary(unfolded).map_err(|_| bad("malformed AAuth-Requirement header"))?;
    let item = match dict.get("requirement") {
        Some(Member::Item(item)) => item,
        Some(Member::InnerList(_)) => {
            return Err(bad("AAuth-Requirement requirement member must be an item"));
        }
        None => return Err(bad("AAuth-Requirement header has no requirement member")),
    };
    let raw = match &item.bare_item {
        BareItem::Token(t) | BareItem::String(t) => t.as_str(),
        _ => return Err(bad("requirement value must be a token or string")),
    };
    if raw.is_empty() {
        return Err(bad("empty requirement value"));
    }
    let requirement = Requirement::from_wire(raw).ok_or_else(|| {
        Error::new(
            ErrorCode::UnsupportedRequirement,
            format!("unsupported AAuth requirement value: {raw}"),
        )
    })?;
    let text = |name: &str| match item.params.get(name) {
        Some(BareItem::String(s) | BareItem::Token(s)) => Some(s.clone()),
        _ => None,
    };
    let challenge = AAuthChallenge {
        requirement,
        resource_token: text("resource-token"),
        url: text("url"),
        code: text("code"),
    };
    challenge.check()?;
    Ok(challenge)
}

pub(crate) fn unfold(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        let newline = c == '\n' || (c == '\r' && chars.peek() == Some(&'\n'));
        if newline {
            if c == '\r' {
                chars.next();
            }
            if matches!(chars.peek(), Some(' ' | '\t')) {
                while matches!(chars.peek(), Some(' ' | '\t')) {
                    chars.next();
                }
                out.push(' ');
                continue;
            }
            out.push('\n');
            continue;
        }
        out.push(c);
    }
    out
}
