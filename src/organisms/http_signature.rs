//! Signing and verifying requests with RFC 9421 under the AAuth profile
//! (draft-hardt-oauth-aauth-protocol-11 Section 11.3).

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::sfv::BareItem;
use crate::atoms::time::unix_now;
use crate::molecules::content_digest::{content_digest, verify_content_digest};
use crate::molecules::keys::{SigningKey, VerifyingKey};
use crate::molecules::request::HttpRequest;
use crate::molecules::signature_header::{build_signature_header, parse_signature_header};
use crate::molecules::signature_input::{SignatureParams, parse_signature_input};
use crate::molecules::signature_key::has_member;
use crate::organisms::signature_base::build_signature_base;

/// The default signature label.
pub const DEFAULT_LABEL: &str = "sig";

/// The default signature window in seconds.
pub const DEFAULT_SIGNATURE_WINDOW: i64 = 60;

/// Components every AAuth request signature must cover.
pub const AAUTH_REQUIRED_COMPONENTS: [&str; 4] =
    ["@method", "@authority", "@path", "signature-key"];

/// Options for [`sign_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignOptions {
    /// Signature label, default `sig`.
    pub label: String,
    /// The `created` time.
    pub created: i64,
    /// Explicit covered components. `None` uses the AAuth defaults:
    /// `@method @authority @path [@query] signature-key`, then
    /// `content-digest` and `content-type` when there is a body.
    pub components: Option<Vec<String>>,
    /// Extra components appended to the list.
    pub additional_components: Vec<String>,
    /// Optional `keyid` parameter.
    pub keyid: Option<String>,
    /// Optional `expires` parameter.
    pub expires: Option<i64>,
}

impl SignOptions {
    /// Defaults with the given `created` time.
    pub fn new(created: i64) -> Self {
        Self {
            label: DEFAULT_LABEL.into(),
            created,
            components: None,
            additional_components: Vec::new(),
            keyid: None,
            expires: None,
        }
    }

    /// Defaults with the current time.
    pub fn now() -> Self {
        Self::new(unix_now())
    }

    /// Use another label.
    pub fn with_label(mut self, label: &str) -> Self {
        self.label = label.into();
        self
    }

    /// Cover exactly these components.
    pub fn with_components(mut self, components: &[&str]) -> Self {
        self.components = Some(components.iter().map(|c| (*c).to_owned()).collect());
        self
    }

    /// Also cover this component.
    pub fn with_additional_component(mut self, component: &str) -> Self {
        self.additional_components.push(component.into());
        self
    }
}

/// The header values written by [`sign_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    /// `Signature-Input` value.
    pub signature_input: String,
    /// `Signature` value.
    pub signature: String,
    /// `Content-Digest` value if it was computed.
    pub content_digest: Option<String>,
}

/// The AAuth default components for a request.
pub fn default_components(request: &HttpRequest) -> Result<Vec<String>> {
    let target = request.target()?;
    let mut components: Vec<String> = vec!["@method".into(), "@authority".into(), "@path".into()];
    if target.query.is_some() {
        components.push("@query".into());
    }
    components.push("signature-key".into());
    if request.body.is_some() {
        components.push("content-digest".into());
        if request.header("content-type").is_some() {
            components.push("content-type".into());
        }
    }
    Ok(components)
}

/// Sign `request` in place: sets `Signature-Key`, `Content-Digest` (when
/// there is a body and no digest yet), `Signature-Input` and `Signature`.
pub fn sign_request(
    request: &mut HttpRequest,
    key: &SigningKey,
    signature_key: &str,
    options: &SignOptions,
) -> Result<SignedHeaders> {
    request.set_header("Signature-Key", signature_key);
    let mut digest = None;
    if let Some(body) = &request.body
        && request.header("content-digest").is_none()
    {
        let value = content_digest(body);
        request.set_header("Content-Digest", &value);
        digest = Some(value);
    }
    let mut components = match &options.components {
        Some(c) => c.clone(),
        None => default_components(request)?,
    };
    for extra in &options.additional_components {
        if !components.contains(extra) {
            components.push(extra.clone());
        }
    }
    let mut params = SignatureParams::new(&options.label, &components, options.created);
    if let Some(expires) = options.expires {
        params = params.with_param("expires", BareItem::Integer(expires));
    }
    if let Some(keyid) = &options.keyid {
        params = params.with_param("keyid", BareItem::String(keyid.clone()));
    }
    let base = build_signature_base(request, &params)?;
    let signature_input = params.to_header();
    let signature = build_signature_header(&options.label, &key.sign(base.as_bytes()));
    request.set_header("Signature-Input", &signature_input);
    request.set_header("Signature", &signature);
    Ok(SignedHeaders {
        signature_input,
        signature,
        content_digest: digest,
    })
}

/// Options for [`verify_request_signature`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOptions {
    /// The verifier's clock (Unix seconds).
    pub now: i64,
    /// Accepted age of `created`, and accepted clock skew, in seconds.
    pub window: i64,
    /// Components that must be covered.
    pub required_components: Vec<String>,
    /// Require `content-digest` and `content-type` coverage when there is a body.
    pub require_body_coverage: bool,
    /// Label to verify. `None` uses the first `Signature-Input` member.
    pub label: Option<String>,
    /// An accepted `keyid` besides the key's thumbprint.
    pub key_id: Option<String>,
}

impl VerifyOptions {
    /// AAuth defaults at the given time.
    pub fn at(now: i64) -> Self {
        Self {
            now,
            window: DEFAULT_SIGNATURE_WINDOW,
            required_components: AAUTH_REQUIRED_COMPONENTS.map(String::from).to_vec(),
            require_body_coverage: false,
            label: None,
            key_id: None,
        }
    }

    /// AAuth defaults at the current time.
    pub fn now() -> Self {
        Self::at(unix_now())
    }

    /// Set the signature window.
    pub fn with_window(mut self, seconds: i64) -> Self {
        self.window = seconds;
        self
    }

    /// Also require this component.
    pub fn with_required_component(mut self, component: &str) -> Self {
        self.required_components.push(component.into());
        self
    }

    /// Require body coverage.
    pub fn with_body_coverage(mut self) -> Self {
        self.require_body_coverage = true;
        self
    }

    /// Verify this label.
    pub fn with_label(mut self, label: &str) -> Self {
        self.label = Some(label.into());
        self
    }
}

/// A verified signature.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedSignature {
    params: SignatureParams,
}

impl VerifiedSignature {
    /// The label.
    pub fn label(&self) -> &str {
        self.params.label()
    }
    /// The signature parameters.
    pub fn params(&self) -> &SignatureParams {
        &self.params
    }
}

/// Verify the request signature with a known key.
///
/// Error codes follow the aauth-go vectors: `invalid_input` for missing
/// required components, `clock_skew` for a `created` in the future,
/// `invalid_key` for a `keyid` that does not match, and
/// `invalid_signature` for everything else.
pub fn verify_request_signature(
    request: &HttpRequest,
    key: &VerifyingKey,
    options: &VerifyOptions,
) -> Result<VerifiedSignature> {
    let params = check_signature_input(request, options)?;
    verify_with_key(request, params, key, options.key_id.as_deref())
}

/// The checks that need no key: `Signature-Input` label, required
/// components, `created`/`expires`, `Content-Digest` and the presence of
/// the `Signature-Key` member for the label.
pub(crate) fn check_signature_input(
    request: &HttpRequest,
    options: &VerifyOptions,
) -> Result<SignatureParams> {
    let invalid = |m: &str| Error::new(ErrorCode::InvalidSignature, m);
    let input = request
        .header("signature-input")
        .ok_or_else(|| invalid("missing Signature-Input"))?;
    let params = parse_signature_input(&input, options.label.as_deref())?;
    let components = params.components()?;

    let mut required = options.required_components.clone();
    if request.header("authorization").is_some() {
        required.push("authorization".into());
    }
    if options.require_body_coverage && request.body.is_some() {
        required.push("content-digest".into());
        required.push("content-type".into());
    }
    let missing: Vec<&str> = required
        .iter()
        .filter(|r| !components.contains(r))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            format!("missing required covered components: {}", missing.join(" ")),
        ));
    }

    let created = params
        .created()
        .ok_or_else(|| invalid("created is missing or not an integer"))?;
    if created > options.now.saturating_add(options.window) {
        return Err(Error::new(
            ErrorCode::ClockSkew,
            "signature created is in the future",
        ));
    }
    if created < options.now.saturating_sub(options.window) {
        return Err(invalid("signature created is outside the signature window"));
    }
    if let Some(expires) = params.param("expires") {
        match expires.as_integer() {
            Some(e) if e > options.now && e >= created => {}
            _ => return Err(invalid("signature has expired")),
        }
    }
    if components.iter().any(|c| c == "content-digest") {
        let ok = match (&request.body, request.header("content-digest")) {
            (Some(body), Some(header)) => verify_content_digest(&header, body),
            _ => false,
        };
        if !ok {
            return Err(invalid("Content-Digest does not match the body"));
        }
    }
    if let Some(signature_key) = request.header("signature-key")
        && !has_member(&signature_key, params.label())
    {
        return Err(invalid("no Signature-Key member for the signature label"));
    }
    Ok(params)
}

/// Key-dependent checks: `keyid`, `alg` and the signature itself.
pub(crate) fn verify_with_key(
    request: &HttpRequest,
    params: SignatureParams,
    key: &VerifyingKey,
    key_id: Option<&str>,
) -> Result<VerifiedSignature> {
    let invalid = |m: &str| Error::new(ErrorCode::InvalidSignature, m);
    if let Some(keyid) = params.keyid() {
        let thumbprint = key.to_jwk().thumbprint()?;
        if keyid != thumbprint && key_id != Some(keyid) {
            return Err(Error::new(
                ErrorCode::InvalidKey,
                "keyid disagrees with the key",
            ));
        }
    }
    if let Some(alg) = params.alg()
        && alg != key.algorithm().http_signature_name()
    {
        return Err(invalid("alg disagrees with the key"));
    }
    let base = build_signature_base(request, &params)?;
    let header = request
        .header("signature")
        .ok_or_else(|| invalid("missing Signature"))?;
    let signature = parse_signature_header(&header, params.label())?;
    key.verify(base.as_bytes(), &signature)?;
    Ok(VerifiedSignature { params })
}
