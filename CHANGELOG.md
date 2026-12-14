# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.6.0] - 2026-12-14

Aligned with the Python reference library `aauth` 0.6.0 / `aauth-signing` 0.3.0;
the version number follows `aauth`.

### Added

- `signature_input_label`: returns the single signature label of a
  `Signature-Input` header, like `signature_input_label()` in
  `aauth-signing` 0.3.0. A missing, empty or malformed header and a header
  with more than one member are rejected as `invalid_signature`.

### Changed

- **Breaking:** `Signature-Input` with more than one dictionary member is
  rejected as `invalid_signature`, also when a label is given, as in
  Python `aauth-signing` 0.3.0. Before, the
  first member (or the one named by the label) was used.

## [0.5.0] - 2026-12-10

Feature parity with the Python reference library `aauth` 0.5.0 for draft
-11; the version number follows it. The JavaScript `@aauth/*` packages are
versioned per package and do not share this number. Intentional
differences from the references are listed in the README.

### Added

- ES384 (ECDSA P-384, `ecdsa-p384-sha384`) for JWS and HTTP signatures.
- `SigningKey::generate` (default feature `getrandom`) and
  `SigningKey::to_private_jwk`; `Jwks::to_value` for serving a JWK Set.
- `Signature-Key` schemes `hwk`, `jkt-jwt`, `jwks_uri` and `jwt` with
  builders, `SignatureKeyMember::parse_scheme`, `resolve_signature_key`
  and `verify_signed_request` (with `AcceptedSchemes`); `x509` is built and
  parsed, and verification reports `unsupported_scheme`.
- `build_jkt_jwt` and `verify_jkt_jwt` for self-issued key delegation.
- `Jwk::thumbprint_sha512`.
- `AAuth-Requirement` (`AAuthChallenge`, `Requirement`, strict RFC 8941
  parsing, `unsupported_requirement` for unknown values), `Accept-Signature`,
  `Signature-Error`, `AAuth-Capabilities`, `AAuth-Access` and
  `Authorization: AAuth` (token68).
- `HttpResponse`, `parse_challenge`, `extract_resource_token`,
  `requirement_response`, `accept_signature_response`, `error_response`
  and `ErrorBody`.
- Interaction codes (Crockford base32, `XXXX-XXXX`) and `access_mode`
  planning.
- RFC 8941 Lists; all AAuth protocol error codes in `ErrorCode`, with
  `ErrorCode::from_wire`.
- Metadata documents (`Metadata`, `MetadataKind`, `metadata_url`,
  `issuer_from_metadata_url`) with issuer, required member and HTTPS
  checks for agent, resource, person server and access server metadata.
- `HttpClient`, `fetch_metadata`, `JwksFetcher` and `JwksCache`: two-step
  key discovery with caching, one refetch on an unknown `kid` and a
  per-URL fetch rate limit; `admit_url` and `atoms::url::is_public_ip` for
  egress checks.
- Feature `async`: `AsyncHttpClient`, `AsyncJwksFetcher` and
  `fetch_metadata_async`.
- `parse_agent_identifier`, `is_endpoint_url` and `is_https_url`.
- Token issuance with expiry bounds: `create_auth_token`,
  `create_person_token`, `create_resource_token` (bound to the verified
  presented token), `bounded_exp`, `new_jti` and `token_needs_refresh`.
- `verify_resource_token` and `verify_presented_token` with the
  `*_resource_token`, `*_presented_token` and `mission_terminated` codes;
  `MissionChecker`.
- `verify_subagent_token` (single level, own key) and
  `verify_upstream_token` (person server federation).
- `RevocationChecker`, `verify_token_with` and
  `ResourceVerifier::verify_with`; `revoked_jwt` for revoked tokens.
- Revocation: `revocation_body`, `sign_revocation_request`,
  `interpret_revocation_response`, `RevocationStore` (keyed by issuer and
  `jti`), `RevocationManager` with cascades, downstream reports and a
  sans-I/O `handle_request`.
- Mission approvals: `build_mission_approval`, `parse_mission_approval`
  (constant-time hash check) and `mission_request`.
- `atoms::url::origin` and `resolve_same_origin`.
- Agent side: `AgentRequestSigner` (`jwt` scheme; body coverage for
  servers), `select_credential`, `prepare_token_exchange` with
  `PreparedExchange::check_auth_token`, `prepare_person_token_request`
  with `PreparedPersonTokenRequest::check_person_token`,
  `build_person_server_request` and `interpret_person_server_response`.
- Deferred responses: `PendingBody`, `pending_response`,
  `token_success_body`, `polling_error_body`, `detect_token_request_mode`.
- `Poller`, a sans-I/O polling state machine (`PollStep`, `PollInput`,
  `PollOutcome`), `pending_location` and `interaction_url`.

### Changed

- `verify_token` rejects an `iat` more than 60 seconds in the future with
  `clock_skew` (`TokenValidation::max_clock_skew`).

- `JwksResolver` moved to `molecules::jwk` (still re-exported from
  `templates::tokens` and the crate root).

## [0.0.1] - unreleased

First pre-release.

### Added

- RFC 8941 structured fields (Dictionary, Inner List, Item, Parameters).
- RFC 9421 signature base, `Signature-Input` and `Signature`; request
  signing and verification with Ed25519 and ES256.
- `Signature-Key` (draft-hardt-httpbis-signature-key-09) parsing with
  member selection by signature label and the `jwt` scheme.
- `Content-Digest` (RFC 9530).
- Compact JWS with `Ed25519` and `ES256`, JWK and JWK thumbprints.
- AAuth token validation and issuance for agent, auth, person and resource
  tokens (draft-hardt-oauth-aauth-protocol-11).
- `ResourceVerifier` for the resource-side request check.
- aauth-go v0.3.0 conformance vectors with SHA-256 pins.

### Interoperability

The following behaviours match the aauth-go reference implementation and
the fixes proposed for the Python `aauth` package:

- The `Signature` member is an RFC 8941 Byte Sequence (standard base64
  with padding), not base64url.
- ES256 signatures are `r‖s` (64 bytes), not DER.
- `aud` is read as a string or a one-element array and written as a string.
- The `Signature-Key` member is selected by the signature label.
- Person tokens with `scope` or `account` are rejected (draft-11 §7.1.2).
- An unusable `Signature-Key` is reported as `invalid_signature`.

[Unreleased]: https://github.com/alpininsight/ais-aauth-rs/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/alpininsight/ais-aauth-rs/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/alpininsight/ais-aauth-rs/compare/v0.0.1...v0.5.0
[0.0.1]: https://github.com/alpininsight/ais-aauth-rs/releases/tag/v0.0.1
