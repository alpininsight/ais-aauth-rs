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
