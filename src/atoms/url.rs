//! A small absolute-URL splitter for the checks AAuth needs. It does not
//! normalise or percent-decode anything.

use std::net::{IpAddr, Ipv4Addr};

/// The parts of an absolute URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParts<'a> {
    /// Scheme as written.
    pub scheme: &'a str,
    /// User info before `@`, if present.
    pub userinfo: Option<&'a str>,
    /// Host (without brackets for IPv6 literals).
    pub host: &'a str,
    /// Port, if present.
    pub port: Option<&'a str>,
    /// Path (may be empty).
    pub path: &'a str,
    /// Query without `?`, if present.
    pub query: Option<&'a str>,
    /// Fragment without `#`, if present.
    pub fragment: Option<&'a str>,
}

/// Split an absolute URL `scheme://[userinfo@]host[:port][path][?query][#fragment]`.
pub fn split_url(url: &str) -> Option<UrlParts<'_>> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
    {
        return None;
    }
    let (rest, fragment) = match rest.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (rest, None),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (rest, None),
    };
    let end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        match tail {
            "" => (h, None),
            t => (h, Some(t.strip_prefix(':')?)),
        }
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
    {
        return None;
    }
    if port.is_some_and(|p| p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit())) {
        return None;
    }
    Some(UrlParts {
        scheme,
        userinfo,
        host,
        port,
        path,
        query,
        fragment,
    })
}

/// The origin `scheme://host[:port]` (lowercased scheme and host).
pub fn origin(url: &str) -> Option<String> {
    let p = split_url(url)?;
    let host = if p.host.contains(':') {
        format!("[{}]", p.host)
    } else {
        p.host.to_owned()
    };
    Some(match p.port {
        Some(port) => format!(
            "{}://{}:{port}",
            p.scheme.to_ascii_lowercase(),
            host.to_ascii_lowercase()
        ),
        None => format!(
            "{}://{}",
            p.scheme.to_ascii_lowercase(),
            host.to_ascii_lowercase()
        ),
    })
}

/// Resolve a `Location` against `base` and require the same origin and no
/// user info. Accepts an absolute URL or an absolute path (`/...`, not
/// `//...`). Returns `None` otherwise.
pub fn resolve_same_origin(base: &str, location: &str) -> Option<String> {
    let base_origin = origin(base)?;
    let resolved = if location.starts_with('/') && !location.starts_with("//") {
        format!("{base_origin}{location}")
    } else {
        location.to_owned()
    };
    let parts = split_url(&resolved)?;
    if parts.userinfo.is_some() || origin(&resolved)? != base_origin {
        return None;
    }
    Some(resolved)
}

/// True if `ip` is a globally routable unicast address: not loopback,
/// private, link-local, unspecified, multicast, broadcast, CGNAT
/// (100.64/10), benchmarking, documentation, unique-local or reserved.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)) // discard
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments
        || o[0] >= 240)
}

#[cfg(test)]
mod origin_tests {
    use super::*;

    #[test]
    fn same_origin_locations() {
        let base = "https://ps.example/token";
        assert_eq!(
            resolve_same_origin(base, "/pending/1").as_deref(),
            Some("https://ps.example/pending/1")
        );
        assert_eq!(
            resolve_same_origin(base, "https://PS.example/p").as_deref(),
            Some("https://PS.example/p")
        );
        for bad in [
            "//evil.example/p",
            "https://evil.example/p",
            "https://u@ps.example/p",
            "p",
            "http://ps.example/p",
            "https://ps.example:8443/p",
        ] {
            assert!(resolve_same_origin(base, bad).is_none(), "{bad}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_urls() {
        let p = split_url("https://u:p@Host.example:8443/a/b?x=1#f").unwrap();
        assert_eq!(p.scheme, "https");
        assert_eq!(p.userinfo, Some("u:p"));
        assert_eq!(p.host, "Host.example");
        assert_eq!(p.port, Some("8443"));
        assert_eq!(p.path, "/a/b");
        assert_eq!(p.query, Some("x=1"));
        assert_eq!(p.fragment, Some("f"));
        let p = split_url("https://[::1]:443").unwrap();
        assert_eq!((p.host, p.port, p.path), ("::1", Some("443"), ""));
        assert!(split_url("/relative").is_none());
        assert!(split_url("https://").is_none());
        assert!(split_url("https://h:x/").is_none());
    }

    #[test]
    fn public_addresses() {
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "198.18.0.1",
            "192.0.2.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "224.0.0.1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }
}
