//! Metadata documents, URL admission and the JWKS fetcher.
//!
//! Ported from the Python reference (tests/test_draft11.py: metadata
//! issuer mismatch rejected, failed JWKS fetch counts toward the rate
//! limit, egress admission rejects http/127.0.0.1/userinfo, new person
//! server metadata fields, resource metadata authorization_endpoint) and
//! the JS `@aauth/protocol` metadata checks.

use ais_aauth::{
    Error, ErrorCode, HttpClient, Jwks, JwksCache, JwksFetcher, JwksResolver, Metadata,
    MetadataKind, Result, SigningKey, admit_url, fetch_metadata, issuer_from_metadata_url,
    metadata_url,
};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

thread_local! {
    static NOW: Cell<i64> = const { Cell::new(1_000_000) };
}

fn clock() -> i64 {
    NOW.with(Cell::get)
}

fn advance(seconds: i64) {
    NOW.with(|n| n.set(n.get() + seconds));
}

#[derive(Default)]
struct Mock {
    docs: RefCell<HashMap<String, Value>>,
    calls: RefCell<Vec<String>>,
}

impl Mock {
    fn put(&self, url: &str, doc: Value) {
        self.docs.borrow_mut().insert(url.into(), doc);
    }
    fn count(&self, url: &str) -> usize {
        self.calls.borrow().iter().filter(|u| *u == url).count()
    }
}

impl HttpClient for &Mock {
    fn get_json(&self, url: &str) -> Result<Value> {
        self.calls.borrow_mut().push(url.into());
        self.docs
            .borrow()
            .get(url)
            .cloned()
            .ok_or_else(|| Error::new(ErrorCode::InvalidRequest, "404"))
    }
}

const ISS: &str = "https://agents.example";
const META: &str = "https://agents.example/.well-known/aauth-agent.json";
const JWKS: &str = "https://agents.example/jwks.json";

fn jwks_with(kid: &str) -> Value {
    let mut jwk = SigningKey::from_ed25519_seed(&[7u8; 32])
        .public_jwk()
        .to_value();
    jwk["kid"] = json!(kid);
    json!({ "keys": [jwk] })
}

fn agent_mock() -> Mock {
    let mock = Mock::default();
    mock.put(META, json!({ "issuer": ISS, "jwks_uri": JWKS }));
    mock.put(JWKS, jwks_with("k1"));
    mock
}

fn fetcher(mock: &Mock) -> JwksFetcher<&Mock> {
    JwksFetcher::with_cache(mock, JwksCache::new(3600, 60).with_clock(clock))
}

#[test]
fn metadata_url_round_trips() {
    let url = metadata_url(ISS, "aauth-agent.json");
    assert_eq!(url, META);
    assert_eq!(issuer_from_metadata_url(&url).unwrap(), ISS);
    for bad in [
        "https://agents.example/jwks.json",
        "https://agents.example/.well-known/",
        "http://agents.example/.well-known/aauth-agent.json",
        "https://agents.example/x/.well-known/aauth-agent.json",
    ] {
        assert!(issuer_from_metadata_url(bad).is_err(), "{bad}");
    }
}

#[test]
fn metadata_issuer_mismatch_is_rejected() {
    let doc = json!({ "issuer": "https://other.example", "jwks_uri": JWKS });
    let err = Metadata::from_value(&doc, MetadataKind::Agent, ISS).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidMetadata);
    let no_issuer = json!({ "jwks_uri": JWKS });
    assert!(Metadata::from_value(&no_issuer, MetadataKind::Agent, ISS).is_err());
}

#[test]
fn required_members_per_kind() {
    let ps = "https://ps.example";
    let full = json!({
        "issuer": ps,
        "jwks_uri": "https://ps.example/jwks",
        "auth_token_endpoint": "https://ps.example/token",
        "person_token_endpoint": "https://ps.example/person",
        "mission_endpoint": "https://ps.example/mission",
        "permission_endpoint": "https://ps.example/permission",
        "audit_endpoint": "https://ps.example/audit",
        "interaction_endpoint": "https://ps.example/interaction",
        "mission_control_endpoint": "https://ps.example/missions",
        "scopes_supported": ["openid", "email"],
        "claims_supported": ["email"],
        "x_vendor": 1
    });
    let m = Metadata::from_value(&full, MetadataKind::PersonServer, ps).unwrap();
    assert_eq!(
        m.mission_control_endpoint.as_deref(),
        Some("https://ps.example/missions")
    );
    assert_eq!(m.extra["x_vendor"], 1);
    assert_eq!(m.to_value(), full);

    let mut missing = full.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("person_token_endpoint");
    let err = Metadata::from_value(&missing, MetadataKind::PersonServer, ps).unwrap_err();
    assert!(err.to_string().contains("person_token_endpoint"));
    // Access servers do not need a person token endpoint.
    Metadata::from_value(&missing, MetadataKind::AccessServer, ps).unwrap();

    // Agents need jwks_uri; resources may omit it.
    assert!(Metadata::from_value(&json!({"issuer": ISS}), MetadataKind::Agent, ISS).is_err());
    Metadata::from_value(&json!({"issuer": ISS}), MetadataKind::Resource, ISS).unwrap();
}

#[test]
fn endpoints_and_uris_must_be_https() {
    let r = "https://resource.example";
    let ok = json!({
        "issuer": r,
        "jwks_uri": "https://resource.example/jwks",
        "authorization_endpoint": "https://resource.example/authorize",
        "resource_token_endpoint": "https://resource.example/rt",
        "scope_descriptions": {"data.read": "Read data"},
        "additional_signature_components": ["content-digest"],
        "signature_window": 60
    });
    let m = Metadata::from_value(&ok, MetadataKind::Resource, r).unwrap();
    assert_eq!(
        m.authorization_endpoint.as_deref(),
        Some("https://resource.example/authorize")
    );
    for (name, value) in [
        (
            "authorization_endpoint",
            "http://resource.example/authorize",
        ),
        (
            "authorization_endpoint",
            "https://resource.example/authorize?x=1",
        ),
        (
            "authorization_endpoint",
            "https://user@resource.example/authorize",
        ),
        ("jwks_uri", "http://resource.example/jwks"),
        ("logo_uri", "ftp://resource.example/logo.png"),
    ] {
        let mut doc = ok.clone();
        doc[name] = json!(value);
        assert!(
            Metadata::from_value(&doc, MetadataKind::Resource, r).is_err(),
            "{name}={value}"
        );
    }
}

#[test]
fn egress_admission() {
    admit_url("https://agents.example/.well-known/aauth-agent.json").unwrap();
    admit_url("https://93.184.216.34/jwks").unwrap();
    for bad in [
        "http://agents.example/jwks",
        "https://127.0.0.1/jwks",
        "https://[::1]/jwks",
        "https://10.0.0.1/jwks",
        "https://169.254.169.254/latest",
        "https://user:pw@agents.example/jwks",
        "https://localhost/jwks",
        "https://agents.example/jwks#x",
        "agents.example/jwks",
    ] {
        assert!(admit_url(bad).is_err(), "{bad}");
    }
}

#[test]
fn fetch_metadata_checks_issuer() {
    let mock = agent_mock();
    let m = fetch_metadata(&&mock, ISS, MetadataKind::Agent).unwrap();
    assert_eq!(m.jwks_uri.as_deref(), Some(JWKS));
    mock.put(
        META,
        json!({ "issuer": "https://evil.example", "jwks_uri": JWKS }),
    );
    assert!(fetch_metadata(&&mock, ISS, MetadataKind::Agent).is_err());
    assert!(fetch_metadata(&&mock, "http://agents.example", MetadataKind::Agent).is_err());
}

#[test]
fn fetcher_discovers_and_caches() {
    let mock = agent_mock();
    let f = fetcher(&mock);
    let jwks: Jwks = f.fetch(ISS, "aauth-agent.json", Some("k1")).unwrap();
    assert_eq!(jwks.keys.len(), 1);
    f.fetch(ISS, "aauth-agent.json", Some("k1")).unwrap();
    assert_eq!(mock.count(META), 1);
    assert_eq!(mock.count(JWKS), 1);
    assert!(f.resolve(ISS, "aauth-agent.json", None).is_some());
    assert!(f.cache().cached(ISS, "aauth-agent.json").is_some());

    // After the TTL both documents are fetched again.
    advance(3601);
    f.fetch(ISS, "aauth-agent.json", None).unwrap();
    assert_eq!(mock.count(META), 2);
    assert_eq!(mock.count(JWKS), 2);
}

#[test]
fn kid_miss_refetches_once_per_interval() {
    let mock = agent_mock();
    let f = fetcher(&mock);
    f.fetch(ISS, "aauth-agent.json", Some("k1")).unwrap();
    advance(61);
    mock.put(JWKS, jwks_with("k2"));
    let jwks = f.fetch(ISS, "aauth-agent.json", Some("k2")).unwrap();
    assert_eq!(jwks.keys[0]["kid"], "k2");
    assert_eq!(mock.count(JWKS), 2);
    // A further miss inside the interval serves the cache, no fetch.
    let jwks = f.fetch(ISS, "aauth-agent.json", Some("k3")).unwrap();
    assert_eq!(jwks.keys[0]["kid"], "k2");
    assert_eq!(mock.count(JWKS), 2);
}

#[test]
fn failed_jwks_fetch_counts_toward_rate_limit() {
    let mock = Mock::default();
    mock.put(META, json!({ "issuer": ISS, "jwks_uri": JWKS }));
    let f = fetcher(&mock);
    assert!(f.fetch(ISS, "aauth-agent.json", None).is_err());
    mock.put(JWKS, jwks_with("k1"));
    let err = f.fetch(ISS, "aauth-agent.json", None).unwrap_err();
    assert!(err.to_string().contains("rate limited"));
    assert_eq!(mock.count(JWKS), 1);
    advance(60);
    f.fetch(ISS, "aauth-agent.json", None).unwrap();
    assert_eq!(mock.count(JWKS), 2);
}

#[test]
fn fetcher_rejects_bad_jwks_uri_and_unknown_dwk() {
    let mock = Mock::default();
    mock.put(
        META,
        json!({ "issuer": ISS, "jwks_uri": "https://127.0.0.1/jwks" }),
    );
    let f = fetcher(&mock);
    assert!(f.fetch(ISS, "aauth-agent.json", None).is_err());
    assert_eq!(mock.count("https://127.0.0.1/jwks"), 0);
    assert!(f.fetch(ISS, "other.json", None).is_err());
    assert!(
        mock.calls
            .borrow()
            .iter()
            .all(|u| !u.ends_with("other.json"))
    );
}

#[test]
fn closures_are_http_clients() {
    let client = |url: &str| -> Result<Value> {
        if url == META {
            Ok(json!({ "issuer": ISS, "jwks_uri": JWKS }))
        } else {
            Ok(jwks_with("k1"))
        }
    };
    let f = JwksFetcher::new(client);
    assert!(f.resolve(ISS, "aauth-agent.json", Some("k1")).is_some());
}

#[cfg(feature = "async")]
mod asynchronous {
    use super::*;
    use ais_aauth::{AsyncHttpClient, AsyncJwksFetcher};
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = future.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    struct Static;

    impl AsyncHttpClient for Static {
        fn get_json(&self, url: &str) -> impl Future<Output = Result<Value>> + Send {
            let value = if url == META {
                json!({ "issuer": ISS, "jwks_uri": JWKS })
            } else {
                jwks_with("k1")
            };
            std::future::ready(Ok(value))
        }
    }

    #[test]
    fn async_fetcher_prefetches_into_sync_cache() {
        let f = AsyncJwksFetcher::new(Static);
        assert!(f.cache().resolve(ISS, "aauth-agent.json", None).is_none());
        block_on(f.fetch(ISS, "aauth-agent.json", Some("k1"))).unwrap();
        assert!(
            f.cache()
                .resolve(ISS, "aauth-agent.json", Some("k1"))
                .is_some()
        );
    }
}
