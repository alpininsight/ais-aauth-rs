//! # ais-aauth
//!
//! A Rust implementation of the AAuth protocol
//! ([draft-hardt-oauth-aauth-protocol-11]) with HTTP message signatures
//! ([RFC 9421]) and the `Signature-Key` header
//! ([draft-hardt-httpbis-signature-key-09]).
//!
//! Status: pre-release (0.0.x). The API can change between versions.
//!
//! The crate is organised in layers, from small building blocks to the
//! complete resource-side check:
//!
//! - [`atoms`]: errors and error codes, base64, RFC 8941 structured fields,
//!   identifier checks, strict JSON.
//! - [`molecules`]: JWKs and keys (Ed25519, ES256, ES384, key generation),
//!   the HTTP request and response models, `Signature-Input`, `Signature`,
//!   `Signature-Key` (all schemes), `Content-Digest`, and the AAuth headers
//!   (`AAuth-Requirement`, `Accept-Signature`, `Signature-Error`,
//!   `AAuth-Capabilities`, `AAuth-Access`).
//! - [`organisms`]: the RFC 9421 signature base, request signing and
//!   verification, `Signature-Key` resolution (`hwk`, `jkt-jwt`,
//!   `jwks_uri`, `jwt`), challenge and error responses, metadata discovery
//!   and JWKS fetching behind the [`HttpClient`] trait, and compact JWS.
//! - [`templates`]: AAuth token validation and issuance (agent, auth,
//!   person and resource tokens).
//! - [`pages`]: [`ResourceVerifier`], the full check a resource runs on an
//!   incoming AAuth request.
//!
//! The most used types are re-exported at the crate root.
//!
//! ## Example
//!
//! ```
//! use ais_aauth::{
//!     HttpRequest, SignOptions, SigningKey, VerifyOptions, build_jwt_signature_key,
//!     sign_request, verify_request_signature,
//! };
//!
//! let key = SigningKey::from_ed25519_seed(&[7u8; 32]);
//! let mut request = HttpRequest::new("GET", "https://resource.example/api/documents");
//! let signature_key = build_jwt_signature_key("sig", "eyJhbGciOiJFZDI1NTE5In0.e30.c2ln");
//! sign_request(&mut request, &key, &signature_key, &SignOptions::new(1_791_275_958))?;
//!
//! let verified = verify_request_signature(
//!     &request,
//!     &key.verifying_key(),
//!     &VerifyOptions::at(1_791_275_958),
//! )?;
//! assert_eq!(verified.label(), "sig");
//! # Ok::<(), ais_aauth::Error>(())
//! ```
//!
//! [draft-hardt-oauth-aauth-protocol-11]: https://datatracker.ietf.org/doc/draft-hardt-oauth-aauth-protocol/11/
//! [RFC 9421]: https://www.rfc-editor.org/rfc/rfc9421
//! [draft-hardt-httpbis-signature-key-09]: https://datatracker.ietf.org/doc/draft-hardt-httpbis-signature-key/09/

pub mod atoms;
pub mod molecules;
pub mod organisms;
pub mod pages;
pub mod templates;

pub use atoms::error::{Error, ErrorCode, Result};
pub use atoms::interaction_code::canonicalize_interaction_code;
#[cfg(feature = "getrandom")]
pub use atoms::interaction_code::generate_interaction_code;
pub use molecules::accept_signature::{
    AcceptSignature, SIGKEY_JKT, SIGKEY_URI, SIGKEY_X509, build_accept_signature,
    parse_accept_signature,
};
pub use molecules::capabilities::{
    AccessMode, AccessModePlan, Capability, build_capabilities_header, parse_capabilities_header,
    plan_access_mode,
};
pub use molecules::content_digest::{content_digest, verify_content_digest};
pub use molecules::deferred::{
    PendingBody, PendingStatus, TokenRequestMode, detect_token_request_mode, pending_response,
    polling_error_body, token_success_body,
};
pub use molecules::error_body::ErrorBody;
pub use molecules::jwk::{Jwk, Jwks, JwksResolver};
pub use molecules::keys::{Algorithm, SigningKey, VerifyingKey, validate_jwk};
pub use molecules::metadata::{Metadata, MetadataKind, issuer_from_metadata_url, metadata_url};
pub use molecules::mission::{
    MissionAction, MissionApproval, build_mission_approval, is_mission_s256, mission_request,
    mission_s256, parse_mission_approval,
};
pub use molecules::request::{HttpRequest, TargetUri};
pub use molecules::requirement::{AAuthChallenge, Requirement, parse_requirement_header};
pub use molecules::response::HttpResponse;
pub use molecules::session::{
    build_aauth_access_header, build_authorization_aauth, parse_authorization_aauth,
};
pub use molecules::signature_error::{SignatureErrorHeader, parse_signature_error};
pub use molecules::signature_header::{build_signature_header, parse_signature_header};
pub use molecules::signature_input::{
    SignatureParams, parse_signature_input, signature_input_label,
};
pub use molecules::signature_key::{
    SignatureKeyMember, SignatureKeyScheme, build_hwk_signature_key, build_jkt_jwt_signature_key,
    build_jwks_uri_signature_key, build_jwt_signature_key, build_x509_signature_key,
    parse_signature_key,
};
pub use organisms::challenge::{
    Challenge, accept_signature_response, error_response, extract_resource_token, parse_challenge,
    requirement_response,
};
#[cfg(feature = "async")]
pub use organisms::discovery::{AsyncHttpClient, AsyncJwksFetcher, fetch_metadata_async};
pub use organisms::discovery::{HttpClient, JwksCache, JwksFetcher, admit_url, fetch_metadata};
pub use organisms::http_signature::{
    AAUTH_REQUIRED_COMPONENTS, DEFAULT_LABEL, DEFAULT_SIGNATURE_WINDOW, SignOptions, SignedHeaders,
    VerifiedSignature, VerifyOptions, sign_request, verify_request_signature,
};
pub use organisms::jws::{DecodedJwt, decode_unverified, sign_jwt};
pub use organisms::key_resolution::{
    AcceptedSchemes, ResolvedKey, build_jkt_jwt, resolve_signature_key, verify_jkt_jwt,
    verify_signed_request,
};
pub use organisms::poller::{
    DEFAULT_MAX_POLLS, DEFAULT_POLL_WAIT, PollInput, PollOptions, PollOutcome, PollStep, Poller,
    interaction_url, pending_location,
};
pub use organisms::signature_base::build_signature_base;
pub use pages::resource::{Requirements, ResourceVerifier, VerifiedRequest};
pub use templates::agent::{
    AgentRequestSigner, Credentials, PersonServerReply, PersonTokenInput, PreparedExchange,
    PreparedPersonTokenRequest, Recipient, TokenExchangeInput, build_person_server_request,
    interpret_person_server_response, prepare_person_token_request, prepare_token_exchange,
    select_credential,
};
pub use templates::delegation::{
    RecipientRole, UpstreamValidation, verify_subagent_token, verify_upstream_token,
};
pub use templates::issuance::{
    AuthTokenParams, MissionChecker, PersonTokenParams, ResourceTokenParams,
    ResourceTokenValidation, create_auth_token, create_person_token, create_resource_token,
    verify_presented_token, verify_resource_token,
};
pub use templates::revocation::{
    IssuedToken, RevocationManager, RevocationReply, RevocationRole, RevocationStore,
    interpret_revocation_response, revocation_body, sign_revocation_request,
};
#[cfg(feature = "getrandom")]
pub use templates::tokens::new_jti;
pub use templates::tokens::{
    DEFAULT_MAX_CLOCK_SKEW, RevocationChecker, TokenBuilder, TokenType, TokenValidation,
    VerifiedToken, bounded_exp, single_audience, token_needs_refresh, verify_token,
    verify_token_with,
};

/// The README example, compiled and run as a doctest.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
