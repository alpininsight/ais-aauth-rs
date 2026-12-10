//! Metadata discovery and JWKS fetching behind a transport trait.
//!
//! The crate does no network I/O itself. The caller implements
//! [`HttpClient`] (or [`AsyncHttpClient`] with the `async` feature) on top
//! of its HTTP stack; this module adds the AAuth rules on top:
//!
//! - two-step discovery: `{iss}/.well-known/{dwk}` gives `jwks_uri`, which
//!   gives the JWK Set; the metadata `issuer` must equal `iss`;
//! - URL admission: only `https` URLs without user info or fragment, and
//!   no IP literal outside the public address space ([`admit_url`]);
//!   clients that resolve DNS should check the resolved addresses with
//!   [`crate::atoms::url::is_public_ip`] before connecting;
//! - a cache with TTL, one refetch when a `kid` is missing, and a minimum
//!   interval between fetches per JWKS URL (failed fetches count).

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::time::unix_now;
use crate::atoms::url::{is_public_ip, split_url};
use crate::molecules::jwk::{Jwks, JwksResolver};
use crate::molecules::metadata::{Metadata, MetadataKind, metadata_url};
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

/// Default cache lifetime of metadata and JWK Sets in seconds.
pub const DEFAULT_CACHE_TTL: i64 = 3600;
/// Default minimum interval between fetches of one JWKS URL in seconds.
pub const DEFAULT_MIN_FETCH_INTERVAL: i64 = 60;

/// A blocking HTTP GET for JSON documents.
pub trait HttpClient {
    /// GET `url` and parse the body as JSON. Non-2xx answers are errors.
    fn get_json(&self, url: &str) -> Result<Value>;
}

impl<F> HttpClient for F
where
    F: Fn(&str) -> Result<Value>,
{
    fn get_json(&self, url: &str) -> Result<Value> {
        self(url)
    }
}

fn network(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message)
}

/// Check that `url` may be fetched: `https`, a host, no user info, no
/// fragment, and no IP literal outside the public address space. Host
/// names are not resolved here.
pub fn admit_url(url: &str) -> Result<()> {
    let parts = split_url(url).ok_or_else(|| network("network URL is not absolute"))?;
    if parts.scheme != "https" || parts.userinfo.is_some() || parts.fragment.is_some() {
        return Err(network(
            "network URL must be https without credentials or fragment",
        ));
    }
    let host = parts.host.to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return Err(network("network URL names a local host"));
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && !is_public_ip(ip)
    {
        return Err(network("network URL names a non-public address"));
    }
    Ok(())
}

/// Fetch and validate `{issuer}/.well-known/{kind.dwk()}`.
pub fn fetch_metadata<C: HttpClient + ?Sized>(
    client: &C,
    issuer: &str,
    kind: MetadataKind,
) -> Result<Metadata> {
    let url = metadata_url(issuer, kind.dwk());
    admit_url(&url)?;
    let value = client.get_json(&url)?;
    Metadata::from_value(&value, kind, issuer)
}

#[derive(Debug, Clone)]
struct Entry<T> {
    value: T,
    fetched_at: i64,
}

#[derive(Debug, Default)]
struct State {
    jwks_uri: HashMap<(String, String), Entry<String>>,
    jwks: HashMap<String, Entry<Jwks>>,
    last_fetch: HashMap<String, i64>,
}

/// The cache and rate limit shared by the blocking and async fetchers.
#[derive(Debug)]
pub struct JwksCache {
    state: Mutex<State>,
    ttl: i64,
    min_fetch_interval: i64,
    clock: fn() -> i64,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_TTL, DEFAULT_MIN_FETCH_INTERVAL)
    }
}

/// What to do for a JWKS lookup.
enum Plan {
    Cached(Jwks),
    Fetch(String),
}

impl JwksCache {
    /// A cache with the given TTL and minimum fetch interval (seconds).
    pub fn new(ttl: i64, min_fetch_interval: i64) -> Self {
        Self {
            state: Mutex::new(State::default()),
            ttl,
            min_fetch_interval,
            clock: unix_now,
        }
    }

    /// Use another clock (for tests).
    pub fn with_clock(mut self, clock: fn() -> i64) -> Self {
        self.clock = clock;
        self
    }

    /// Forget everything.
    pub fn clear(&self) {
        if let Ok(mut s) = self.state.lock() {
            *s = State::default();
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| Error::new(ErrorCode::ServerError, "JWKS cache lock poisoned"))
    }

    fn cached_jwks_uri(&self, issuer: &str, dwk: &str) -> Result<Option<String>> {
        let now = (self.clock)();
        let s = self.lock()?;
        Ok(s.jwks_uri
            .get(&(issuer.to_owned(), dwk.to_owned()))
            .filter(|e| now - e.fetched_at <= self.ttl)
            .map(|e| e.value.clone()))
    }

    fn store_jwks_uri(&self, issuer: &str, dwk: &str, uri: &str) -> Result<()> {
        let now = (self.clock)();
        self.lock()?.jwks_uri.insert(
            (issuer.to_owned(), dwk.to_owned()),
            Entry {
                value: uri.to_owned(),
                fetched_at: now,
            },
        );
        Ok(())
    }

    fn plan(&self, jwks_uri: &str, kid: Option<&str>) -> Result<Plan> {
        let now = (self.clock)();
        let s = self.lock()?;
        let may_fetch = s
            .last_fetch
            .get(jwks_uri)
            .is_none_or(|t| now - t >= self.min_fetch_interval);
        if let Some(e) = s
            .jwks
            .get(jwks_uri)
            .filter(|e| now - e.fetched_at <= self.ttl)
        {
            let has_kid = kid.is_none_or(|k| {
                e.value
                    .keys
                    .iter()
                    .any(|j| j.get("kid").and_then(Value::as_str) == Some(k))
            });
            if has_kid || !may_fetch {
                return Ok(Plan::Cached(e.value.clone()));
            }
        }
        if !may_fetch {
            return Err(Error::new(
                ErrorCode::UnknownKey,
                "JWKS fetch rate limited for this URL",
            ));
        }
        Ok(Plan::Fetch(jwks_uri.to_owned()))
    }

    fn record_fetch(&self, jwks_uri: &str, result: Option<&Jwks>) -> Result<()> {
        let now = (self.clock)();
        let mut s = self.lock()?;
        s.last_fetch.insert(jwks_uri.to_owned(), now);
        if let Some(jwks) = result {
            s.jwks.insert(
                jwks_uri.to_owned(),
                Entry {
                    value: jwks.clone(),
                    fetched_at: now,
                },
            );
        }
        Ok(())
    }

    /// The cached set for an issuer, without any fetch.
    pub fn cached(&self, issuer: &str, dwk: &str) -> Option<Jwks> {
        let uri = self.cached_jwks_uri(issuer, dwk).ok()??;
        let now = (self.clock)();
        let s = self.state.lock().ok()?;
        s.jwks
            .get(&uri)
            .filter(|e| now - e.fetched_at <= self.ttl)
            .map(|e| e.value.clone())
    }
}

/// A read-only view of a cache: resolves only what is already cached.
/// Useful after prefetching with [`AsyncJwksFetcher`].
impl JwksResolver for JwksCache {
    fn resolve(&self, issuer: &str, dwk: &str, _kid: Option<&str>) -> Option<Jwks> {
        self.cached(issuer, dwk)
    }
}

fn jwks_from(value: &Value) -> Result<Jwks> {
    Jwks::from_value(value).map_err(|_| Error::new(ErrorCode::UnknownKey, "invalid JWKS document"))
}

fn metadata_kind(dwk: &str) -> Result<MetadataKind> {
    MetadataKind::from_dwk(dwk)
        .ok_or_else(|| Error::new(ErrorCode::InvalidJwt, format!("unknown dwk {dwk}")))
}

fn jwks_uri_of(metadata: &Metadata) -> Result<String> {
    metadata
        .jwks_uri
        .clone()
        .ok_or_else(|| Error::new(ErrorCode::InvalidMetadata, "metadata has no jwks_uri"))
}

/// A blocking [`JwksResolver`] that discovers and caches JWK Sets.
#[derive(Debug)]
pub struct JwksFetcher<C> {
    client: C,
    cache: JwksCache,
}

impl<C: HttpClient> JwksFetcher<C> {
    /// A fetcher with the default cache.
    pub fn new(client: C) -> Self {
        Self::with_cache(client, JwksCache::default())
    }

    /// A fetcher with a configured cache.
    pub fn with_cache(client: C, cache: JwksCache) -> Self {
        Self { client, cache }
    }

    /// The cache.
    pub fn cache(&self) -> &JwksCache {
        &self.cache
    }

    /// The JWK Set of `issuer` for document `dwk`.
    pub fn fetch(&self, issuer: &str, dwk: &str, kid: Option<&str>) -> Result<Jwks> {
        let uri = match self.cache.cached_jwks_uri(issuer, dwk)? {
            Some(uri) => uri,
            None => {
                let metadata = fetch_metadata(&self.client, issuer, metadata_kind(dwk)?)?;
                let uri = jwks_uri_of(&metadata)?;
                self.cache.store_jwks_uri(issuer, dwk, &uri)?;
                uri
            }
        };
        match self.cache.plan(&uri, kid)? {
            Plan::Cached(jwks) => Ok(jwks),
            Plan::Fetch(uri) => {
                let result = admit_url(&uri)
                    .and_then(|()| self.client.get_json(&uri))
                    .and_then(|v| jwks_from(&v));
                self.cache.record_fetch(&uri, result.as_ref().ok())?;
                result
            }
        }
    }
}

impl<C: HttpClient> JwksResolver for JwksFetcher<C> {
    fn resolve(&self, issuer: &str, dwk: &str, kid: Option<&str>) -> Option<Jwks> {
        self.fetch(issuer, dwk, kid).ok()
    }
}

#[cfg(feature = "async")]
pub use self::asynchronous::{AsyncHttpClient, AsyncJwksFetcher, fetch_metadata_async};

#[cfg(feature = "async")]
mod asynchronous {
    use super::*;
    use std::future::Future;

    /// An async HTTP GET for JSON documents (feature `async`). No runtime
    /// is required by this crate.
    pub trait AsyncHttpClient {
        /// GET `url` and parse the body as JSON. Non-2xx answers are errors.
        fn get_json(&self, url: &str) -> impl Future<Output = Result<Value>> + Send;
    }

    /// Fetch and validate `{issuer}/.well-known/{kind.dwk()}` (feature `async`).
    pub async fn fetch_metadata_async<C: AsyncHttpClient + ?Sized>(
        client: &C,
        issuer: &str,
        kind: MetadataKind,
    ) -> Result<Metadata> {
        let url = metadata_url(issuer, kind.dwk());
        admit_url(&url)?;
        let value = client.get_json(&url).await?;
        Metadata::from_value(&value, kind, issuer)
    }

    /// The async counterpart of [`JwksFetcher`] (feature `async`).
    ///
    /// Verification in this crate is synchronous. Prefetch the keys a token
    /// needs with [`AsyncJwksFetcher::prefetch_for_token`], then verify with
    /// [`AsyncJwksFetcher::cache`] as the [`JwksResolver`].
    #[derive(Debug)]
    pub struct AsyncJwksFetcher<C> {
        client: C,
        cache: JwksCache,
    }

    impl<C: AsyncHttpClient> AsyncJwksFetcher<C> {
        /// A fetcher with the default cache.
        pub fn new(client: C) -> Self {
            Self::with_cache(client, JwksCache::default())
        }

        /// A fetcher with a configured cache.
        pub fn with_cache(client: C, cache: JwksCache) -> Self {
            Self { client, cache }
        }

        /// The cache, usable as a [`JwksResolver`] for what was fetched.
        pub fn cache(&self) -> &JwksCache {
            &self.cache
        }

        /// The JWK Set of `issuer` for document `dwk`.
        pub async fn fetch(&self, issuer: &str, dwk: &str, kid: Option<&str>) -> Result<Jwks> {
            let uri = match self.cache.cached_jwks_uri(issuer, dwk)? {
                Some(uri) => uri,
                None => {
                    let metadata =
                        fetch_metadata_async(&self.client, issuer, metadata_kind(dwk)?).await?;
                    let uri = jwks_uri_of(&metadata)?;
                    self.cache.store_jwks_uri(issuer, dwk, &uri)?;
                    uri
                }
            };
            match self.cache.plan(&uri, kid)? {
                Plan::Cached(jwks) => Ok(jwks),
                Plan::Fetch(uri) => {
                    let result = match admit_url(&uri) {
                        Ok(()) => self.client.get_json(&uri).await.and_then(|v| jwks_from(&v)),
                        Err(e) => Err(e),
                    };
                    self.cache.record_fetch(&uri, result.as_ref().ok())?;
                    result
                }
            }
        }

        /// Fetch the issuer keys a JWT names (`iss`, `dwk`, header `kid`),
        /// without verifying the token.
        pub async fn prefetch_for_token(&self, token: &str) -> Result<Jwks> {
            let jwt = crate::organisms::jws::decode_unverified(token)?;
            let (Some(iss), Some(dwk)) = (jwt.claim_str("iss"), jwt.claim_str("dwk")) else {
                return Err(Error::new(ErrorCode::InvalidJwt, "JWT missing iss or dwk"));
            };
            self.fetch(iss, dwk, jwt.kid()).await
        }
    }
}
