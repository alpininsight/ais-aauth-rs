# ais-aauth

Rust implementation of the [AAuth protocol][aauth]: agents sign HTTP
requests with [RFC 9421][rfc9421] HTTP Message Signatures and present their
token in the [`Signature-Key`][sigkey] header; resources verify the
signature and the token.

**Status: pre-release (0.5.x).** The API can change between versions. Do not
use it in production yet.

The version follows the Python reference library [`aauth`][aauth-py] 0.5.0:
`ais-aauth` 0.5.0 covers the same draft -11 feature set. The JavaScript
packages version each package on its own (`@aauth/protocol` 2.0.0,
`@aauth/resource` 3.2.0, `@aauth/agent` 4.1.1), so their numbers do not
match.

## Supported specifications

| Specification | Version | Coverage |
|---|---|---|
| [draft-hardt-oauth-aauth-protocol][aauth] | -11 | agent, auth, person and resource tokens (issue with expiry bounds, verify); resource-side request verification; metadata documents and key discovery; sub-agent and upstream delegation; missions; revocation with cascades; deferred responses and polling; agent-side exchanges; `AAuth-Requirement`, `AAuth-Capabilities`, `AAuth-Access` / `Authorization: AAuth`, interaction codes, `access_mode`, error bodies |
| [draft-hardt-httpbis-signature-key][sigkey] | -09 | `Signature-Key` Dictionary, member selection by label; `hwk`, `jkt-jwt`, `jwks_uri` and `jwt` build and verify; `x509` build and parse only; `Signature-Error`. AAuth resources accept `jwt` only |
| [RFC 9421][rfc9421] | | `Accept-Signature`, signature base, `Signature-Input`, `Signature`, Ed25519, ECDSA P-256 and P-384 (`r‖s`) |
| [RFC 8941][rfc8941] | | Dictionaries, Lists, Inner Lists, Items, Parameters, all bare item types |
| [RFC 9530][rfc9530] | | `Content-Digest` with SHA-256 (verify also SHA-512) |
| RFC 7515 / 7517 / 7638 / 9864 | | compact JWS with `Ed25519`, `ES256` and `ES384`, JWK, JWK Sets, JWK thumbprints (SHA-256, SHA-512), key generation |

Interoperability is tested against the [aauth-go][aauth-go] v0.3.0
conformance vectors (included under `tests/vectors/aauth-go/`, MIT).

## Example

```rust
use ais_aauth::{
    HttpRequest, Requirements, ResourceVerifier, SignOptions, SigningKey, TokenBuilder,
    Jwks, build_jwt_signature_key, sign_request,
};

let now = 1_800_000_000;

// Agent server: issues an agent token bound to the agent's key.
let agent_server = SigningKey::from_ed25519_seed(&[1; 32]);
let agent = SigningKey::from_ed25519_seed(&[2; 32]);
let agent_token = TokenBuilder::agent("https://agent.example")
    .subject("aauth:assistant@agent.example")
    .jti("agent-token-1")
    .lifetime(now, now + 3600)
    .confirmation_key(&agent.public_jwk())
    .sign(&agent_server, "as-1")?;

// Agent: signs a request and carries the token in Signature-Key.
let mut request = HttpRequest::new("GET", "https://resource.example/api/documents");
let signature_key = build_jwt_signature_key("sig", &agent_token);
sign_request(&mut request, &agent, &signature_key, &SignOptions::new(now))?;

// Resource: verifies the request. The resolver returns the issuer's JWKS
// (normally fetched from {iss}/.well-known/{dwk} and its jwks_uri).
let mut issuer_jwk = agent_server.public_jwk();
issuer_jwk.kid = Some("as-1".into());
let jwks = Jwks::new([issuer_jwk]);
let resolver = move |iss: &str, _dwk: &str, _kid: Option<&str>| {
    (iss == "https://agent.example").then(|| jwks.clone())
};
let verifier = ResourceVerifier::new(resolver, ["resource.example"]);
let verified = verifier.verify(&request, &Requirements::default(), now)?;
assert_eq!(verified.agent_id(), Some("aauth:assistant@agent.example"));
# Ok::<(), ais_aauth::Error>(())
```

Errors carry the wire error code (`invalid_signature`, `invalid_input`,
`unsupported_scheme`, `invalid_jwt`, `expired_jwt`, `clock_skew`, ...) via
`Error::code()`.

## Crate layout

The modules follow an atomic design, from small parts to complete flows:

- `atoms`: errors, base64, RFC 8941, identifiers, URLs, strict JSON
- `molecules`: JWK and keys, request model, `Signature-Input`, `Signature`,
  `Signature-Key`, `Content-Digest`, AAuth headers, metadata documents,
  mission approvals
- `organisms`: signature base, request signing and verification, JWS,
  challenges, metadata discovery and JWKS fetching, the deferred-response
  poller
- `templates`: AAuth token validation and issuance (with expiry bounds),
  resource tokens, sub-agent and upstream delegation, revocation, and the
  agent side (request signer, credential choice, person server exchanges)
- `pages`: `ResourceVerifier`

The core is synchronous and does no I/O. Deferred (202) responses are
handled by `Poller`, a state machine: each step says what to do next
(send a signed GET or POST, sleep, show an interaction code, answer a
clarification), and the caller feeds the result back. The same machine
serves blocking and async code. Keys come in through the
`JwksResolver` trait. `JwksFetcher` implements it on top of an `HttpClient`
trait the caller provides: it discovers `{iss}/.well-known/{dwk}`, checks
the metadata `issuer`, admits only public `https` URLs, caches documents
(one hour by default), refetches once when a `kid` is missing and fetches
a JWKS URL at most once a minute (failed fetches count). Clients that
resolve DNS should also check the resolved address with
`atoms::url::is_public_ip`.

## Differences from the reference libraries

Where porting would be unsafe or ambiguous, this crate is stricter on
purpose:

- ES256 signatures are raw `r‖s` only; there is no DER fallback.
- The legacy Signature-Key Inner List form and the removed headers
  `Signature-Requirement`, `AAuth`, `Agent-Auth` and `AAuth-Mission` are
  not read.
- `AAuth-Requirement` is parsed strictly as an RFC 8941 Dictionary;
  unknown requirement values are `unsupported_requirement`.
- Unmet resource requirements are `invalid_request`.
- No network I/O in the crate: discovery goes through the `HttpClient`
  trait, polling through the `Poller` state machine, revocation
  notifications through a caller callback.
- An interaction challenge without `url` gives `url: None` (compose it from
  the person server's `interaction_endpoint`) instead of falling back to
  the pending URL.
- JSON this crate writes (revocation body, mission blob) has sorted
  members; receivers parse or hash the bytes they get, so this does not
  affect interoperability.

Not supported yet: ES512, Ed448, RSA and ML-DSA keys, `x509` verification,
platform keychains and hardware keys, and MCP or HTTP client wrappers.

## Features

- `getrandom` (default): `SigningKey::generate` with the operating system
  random number generator.
- `async`: `AsyncHttpClient` and `AsyncJwksFetcher`. No runtime dependency;
  prefetch keys asynchronously, then verify with the cache as the
  `JwksResolver`.

## Minimum supported Rust version

Rust 1.88 (edition 2024).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and
[NOTICE](NOTICE). The aauth-go test vectors in `tests/vectors/aauth-go/`
remain under the MIT License (see the `LICENSE` file there) and are not part
of the published crate.

[aauth]: https://datatracker.ietf.org/doc/draft-hardt-oauth-aauth-protocol/
[sigkey]: https://datatracker.ietf.org/doc/draft-hardt-httpbis-signature-key/
[rfc9421]: https://www.rfc-editor.org/rfc/rfc9421
[rfc8941]: https://www.rfc-editor.org/rfc/rfc8941
[rfc9530]: https://www.rfc-editor.org/rfc/rfc9530
[aauth-py]: https://pypi.org/project/aauth/0.5.0/
[aauth-go]: https://github.com/aauth-dev/aauth-go
