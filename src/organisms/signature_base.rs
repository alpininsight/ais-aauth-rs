//! The RFC 9421 signature base (Section 2.5).

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::molecules::request::HttpRequest;
use crate::molecules::signature_input::SignatureParams;
use std::fmt::Write as _;

/// Build the signature base for `request` and `params`.
///
/// Supported derived components: `@method`, `@authority`, `@path`,
/// `@query`, `@scheme`, `@target-uri`, `@request-target`. Header fields
/// are referenced by lowercase name and must be present.
pub fn build_signature_base(request: &HttpRequest, params: &SignatureParams) -> Result<String> {
    let invalid = |m: String| Error::new(ErrorCode::InvalidSignature, m);
    let target = request.target()?;
    let components = params.components()?;
    let mut out = String::new();
    for (i, name) in components.iter().enumerate() {
        if components[..i].contains(name) {
            return Err(invalid(format!("component {name} is covered twice")));
        }
        let value = match name.as_str() {
            "@method" => request.method.clone(),
            "@authority" => target.authority.clone(),
            "@path" => target.path.clone(),
            "@query" => format!("?{}", target.query.as_deref().unwrap_or_default()),
            "@scheme" => target.scheme.clone(),
            "@target-uri" => request.target_uri.clone(),
            "@request-target" => match &target.query {
                Some(q) => format!("{}?{q}", target.path),
                None => target.path.clone(),
            },
            n if n.starts_with('@') => {
                return Err(invalid(format!("derived component {n} is not supported")));
            }
            n => {
                if n.is_empty() || n.bytes().any(|c| c.is_ascii_uppercase()) {
                    return Err(invalid(format!("invalid component name {n}")));
                }
                let value = request
                    .header(n)
                    .ok_or_else(|| invalid(format!("covered header {n} is missing")))?;
                if value.contains(['\r', '\n']) {
                    return Err(invalid(format!("header {n} contains a line break")));
                }
                value
            }
        };
        let _ = writeln!(out, "\"{name}\": {value}");
    }
    let _ = write!(out, "\"@signature-params\": {}", params.serialize_value());
    Ok(out)
}
