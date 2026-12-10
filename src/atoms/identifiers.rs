//! AAuth identifier checks (draft-hardt-oauth-aauth-protocol-11 Section 11.1).

/// A server identifier is a lowercase `https` origin without port, path,
/// query or fragment, for example `https://ps.example`.
pub fn is_server_identifier(value: &str) -> bool {
    let Some(host) = value.strip_prefix("https://") else {
        return false;
    };
    !host.is_empty()
        && host.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'.' | b'_')
        })
}

/// An agent identifier has the form `aauth:local@domain`, for example
/// `aauth:assistant@agent.example` or `aauth:assistant+worker1@agent.example`.
pub fn is_agent_identifier(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("aauth:") else {
        return false;
    };
    let Some((local, domain)) = rest.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 255
        || !local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'+' | b'.' | b'-'))
    {
        return false;
    }
    let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let d = domain.as_bytes();
    match (d.first(), d.last()) {
        (Some(&first), Some(&last)) => {
            edge(first) && edge(last) && d.iter().all(|&c| edge(c) || c == b'.' || c == b'-')
        }
        _ => false,
    }
}

/// Split an agent identifier into its local part and domain.
pub fn parse_agent_identifier(value: &str) -> Option<(&str, &str)> {
    if !is_agent_identifier(value) {
        return None;
    }
    value.strip_prefix("aauth:")?.split_once('@')
}

/// An endpoint URL (`*_endpoint` metadata): `https`, a host, no query and
/// no fragment.
pub fn is_endpoint_url(value: &str) -> bool {
    crate::atoms::url::split_url(value).is_some_and(|p| {
        p.scheme == "https" && p.userinfo.is_none() && p.query.is_none() && p.fragment.is_none()
    })
}

/// Any other URL in metadata (for example `jwks_uri` or `logo_uri`): `https`
/// with a host and no user info.
pub fn is_https_url(value: &str) -> bool {
    crate::atoms::url::split_url(value).is_some_and(|p| p.scheme == "https" && p.userinfo.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_identifiers() {
        assert!(is_server_identifier("https://ps.example"));
        for bad in [
            "http://ps.example",
            "https://Ps.example",
            "https://ps.example/",
            "https://ps.example:443",
            "https://",
            "https://u@ps.example",
            "https://ps.example?x",
        ] {
            assert!(!is_server_identifier(bad), "{bad}");
        }
    }

    #[test]
    fn urls() {
        assert!(is_endpoint_url("https://ps.example/token"));
        assert!(is_endpoint_url("https://ps.example:8443/token"));
        for bad in [
            "http://ps.example/token",
            "https://ps.example/t?x=1",
            "https://ps.example/t#f",
            "https://u@ps.example/t",
            "/token",
        ] {
            assert!(!is_endpoint_url(bad), "{bad}");
        }
        assert!(is_https_url("https://ps.example/jwks?v=1"));
        assert!(!is_https_url("http://ps.example/jwks"));
        assert_eq!(
            parse_agent_identifier("aauth:Agent@agent.example"),
            Some(("Agent", "agent.example"))
        );
        assert_eq!(parse_agent_identifier("aauth:agent"), None);
    }

    #[test]
    fn agent_identifiers() {
        assert!(is_agent_identifier("aauth:assistant@agent.example"));
        assert!(is_agent_identifier("aauth:assistant+worker1@agent.example"));
        for bad in [
            "assistant@agent.example",
            "aauth:@agent.example",
            "aauth:a@Agent.example",
            "aauth:a@-agent.example",
            "aauth:a b@agent.example",
            "aauth:a@b@agent.example",
        ] {
            assert!(!is_agent_identifier(bad), "{bad}");
        }
    }
}
