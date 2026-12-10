//! A minimal HTTP request model and target URI handling for RFC 9421.

use crate::atoms::error::{Error, ErrorCode, Result};

/// An HTTP request as seen by the signer or the verifier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpRequest {
    /// The method, for example `GET`.
    pub method: String,
    /// The absolute target URI, for example `https://resource.example/api?x=1`.
    pub target_uri: String,
    /// Header fields in order. Names are matched case-insensitively.
    pub headers: Vec<(String, String)>,
    /// The body, if any.
    pub body: Option<Vec<u8>>,
}

impl HttpRequest {
    /// A request without headers or body.
    pub fn new(method: impl Into<String>, target_uri: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            target_uri: target_uri.into(),
            ..Self::default()
        }
    }

    /// Add a header field (builder style).
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Set the body (builder style).
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// The field value for `name`: all lines trimmed and joined with `", "`
    /// (RFC 9421 Section 2.1).
    pub fn header(&self, name: &str) -> Option<String> {
        let values: Vec<&str> = self
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
            .collect();
        if values.is_empty() {
            None
        } else {
            Some(values.join(", "))
        }
    }

    /// Replace all fields named `name` with one value.
    pub fn set_header(&mut self, name: &str, value: &str) {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        self.headers.push((name.to_owned(), value.to_owned()));
    }

    /// The parsed target URI.
    pub fn target(&self) -> Result<TargetUri> {
        TargetUri::parse(&self.target_uri)
    }
}

/// The parts of an absolute target URI that RFC 9421 derived components use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetUri {
    /// Lowercase scheme.
    pub scheme: String,
    /// Lowercase authority without a default port.
    pub authority: String,
    /// Path, `/` if empty.
    pub path: String,
    /// Query without the leading `?`, if present.
    pub query: Option<String>,
}

impl TargetUri {
    /// Parse an absolute URI. User info is rejected; the fragment is dropped.
    pub fn parse(uri: &str) -> Result<Self> {
        let err = || Error::new(ErrorCode::InvalidInput, "invalid target URI");
        let (scheme, rest) = uri.split_once("://").ok_or_else(err)?;
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        {
            return Err(err());
        }
        let scheme = scheme.to_ascii_lowercase();
        let rest = rest.split('#').next().unwrap_or_default();
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.is_empty()
            || authority.contains('@')
            || authority.bytes().any(|c| c.is_ascii_whitespace())
        {
            return Err(err());
        }
        let mut authority = authority.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "https" => Some(":443"),
            "http" => Some(":80"),
            _ => None,
        };
        if let Some(stripped) = default_port.and_then(|p| authority.strip_suffix(p)) {
            authority = stripped.to_owned();
        }
        let (path, query) = match tail.split_once('?') {
            Some((p, q)) => (p, Some(q.to_owned())),
            None => (tail, None),
        };
        Ok(Self {
            scheme,
            authority,
            path: if path.is_empty() {
                "/".into()
            } else {
                path.into()
            },
            query,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_target_uri() {
        let t = TargetUri::parse("HTTPS://Resource.Example:443/api/x?a=1&b=2#frag").unwrap();
        assert_eq!(t.scheme, "https");
        assert_eq!(t.authority, "resource.example");
        assert_eq!(t.path, "/api/x");
        assert_eq!(t.query.as_deref(), Some("a=1&b=2"));
        let t = TargetUri::parse("https://r.example:8443").unwrap();
        assert_eq!(
            (t.authority.as_str(), t.path.as_str()),
            ("r.example:8443", "/")
        );
        assert!(TargetUri::parse("/relative").is_err());
        assert!(TargetUri::parse("https://user@r.example/").is_err());
    }

    #[test]
    fn combines_header_lines() {
        let r = HttpRequest::new("GET", "https://r.example/")
            .with_header("X-A", " 1 ")
            .with_header("x-a", "2");
        assert_eq!(r.header("x-a").as_deref(), Some("1, 2"));
        assert_eq!(r.header("x-b"), None);
    }
}
