//! The `Signature-Error` response header (draft-hardt-httpbis-signature-key-09).
//!
//! Example: `error=invalid_input, required_input=("@method" "@authority")`.

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::sfv::{BareItem, Dictionary, InnerList, Item, Member, parse_dictionary};

/// The response header name.
pub const SIGNATURE_ERROR: &str = "Signature-Error";

/// A `Signature-Error` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureErrorHeader {
    /// The error code, for example `invalid_signature`.
    pub error: String,
    /// With `invalid_input`: the components that must be covered.
    pub required_input: Option<Vec<String>>,
    /// With `unsupported_algorithm`: the algorithms the server accepts.
    pub supported_algorithms: Option<Vec<String>>,
}

impl SignatureErrorHeader {
    /// An error without details.
    pub fn new(code: ErrorCode) -> Self {
        Self {
            error: code.as_str().into(),
            required_input: None,
            supported_algorithms: None,
        }
    }

    /// The header for a verification error. Only the signature-layer codes
    /// (`invalid_signature`, `invalid_input`, `unsupported_scheme`,
    /// `unsupported_algorithm`, `invalid_key`, `unknown_key`,
    /// `invalid_jwt`, `expired_jwt`, `clock_skew`) belong in
    /// `Signature-Error`; other codes return `None`.
    pub fn from_error(error: &Error) -> Option<Self> {
        use ErrorCode::*;
        matches!(
            error.code(),
            InvalidSignature
                | InvalidInput
                | UnsupportedScheme
                | UnsupportedAlgorithm
                | InvalidKey
                | UnknownKey
                | InvalidJwt
                | ExpiredJwt
                | ClockSkew
        )
        .then(|| Self::new(error.code()))
    }

    /// Add the required components (sent with `invalid_input` only).
    pub fn with_required_input(mut self, components: &[&str]) -> Self {
        self.required_input = Some(components.iter().map(|c| (*c).to_owned()).collect());
        self
    }

    /// Add the supported algorithms (sent with `unsupported_algorithm` only).
    pub fn with_supported_algorithms(mut self, algs: &[&str]) -> Self {
        self.supported_algorithms = Some(algs.iter().map(|a| (*a).to_owned()).collect());
        self
    }

    /// Serialize. `required_input` is only written for `invalid_input` and
    /// `supported_algorithms` only for `unsupported_algorithm`.
    pub fn to_header(&self) -> Result<String> {
        if !crate::atoms::sfv::is_token(&self.error) {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                "error must be a token",
            ));
        }
        let mut dict = Dictionary::default();
        dict.insert(
            "error",
            Member::Item(Item::new(BareItem::Token(self.error.clone()))),
        );
        let list = |values: &[String]| {
            Member::InnerList(InnerList {
                items: values
                    .iter()
                    .map(|v| Item::new(BareItem::String(v.clone())))
                    .collect(),
                ..InnerList::default()
            })
        };
        if self.error == ErrorCode::InvalidInput.as_str()
            && let Some(r) = &self.required_input
        {
            dict.insert("required_input", list(r));
        }
        if self.error == ErrorCode::UnsupportedAlgorithm.as_str()
            && let Some(a) = &self.supported_algorithms
        {
            dict.insert("supported_algorithms", list(a));
        }
        Ok(dict.serialize())
    }
}

/// Parse `Signature-Error`.
pub fn parse_signature_error(value: &str) -> Result<SignatureErrorHeader> {
    let bad = |m: &str| Error::new(ErrorCode::InvalidRequest, m);
    let dict = parse_dictionary(value.trim()).map_err(|_| bad("malformed Signature-Error"))?;
    let error = match dict.get("error") {
        Some(Member::Item(item)) => match &item.bare_item {
            BareItem::Token(t) | BareItem::String(t) if !t.is_empty() => t.clone(),
            _ => return Err(bad("Signature-Error error must be a token")),
        },
        _ => return Err(bad("Signature-Error has no error member")),
    };
    let list = |name: &str| match dict.get(name) {
        Some(Member::InnerList(l)) => l
            .items
            .iter()
            .map(|i| i.bare_item.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>(),
        _ => None,
    };
    Ok(SignatureErrorHeader {
        error,
        required_input: list("required_input"),
        supported_algorithms: list("supported_algorithms"),
    })
}
