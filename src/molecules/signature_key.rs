//! The `Signature-Key` field (draft-hardt-httpbis-signature-key-09).
//!
//! The field is a Dictionary keyed by signature label. The member for the
//! label of a signature is a Token naming the scheme, with parameters, for
//! example `sig=jwt;jwt="eyJ..."`. Other members are ignored.

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::sfv::{BareItem, Dictionary, Item, Member, Parameters, parse_dictionary};

/// The member of `Signature-Key` for one signature label.
#[derive(Debug, Clone, PartialEq)]
pub struct SignatureKeyMember {
    /// The signature label.
    pub label: String,
    /// The scheme, for example `jwt`, `hwk` or `jwks_uri`.
    pub scheme: String,
    /// The scheme parameters.
    pub params: Parameters,
}

impl SignatureKeyMember {
    /// A string parameter.
    pub fn param_str(&self, name: &str) -> Option<&str> {
        self.params.get(name).and_then(BareItem::as_str)
    }

    /// The AAuth agent profile: only the `jwt` scheme is accepted
    /// (`unsupported_scheme` otherwise), and it needs a non-empty `jwt`
    /// string parameter (`invalid_signature` otherwise).
    pub fn require_jwt(&self) -> Result<&str> {
        if self.scheme != "jwt" {
            return Err(Error::new(
                ErrorCode::UnsupportedScheme,
                format!(
                    "Signature-Key scheme {} is not accepted, AAuth agents use jwt",
                    self.scheme
                ),
            ));
        }
        match self.param_str("jwt") {
            Some(token) if !token.is_empty() => Ok(token),
            _ => Err(Error::new(
                ErrorCode::InvalidSignature,
                "Signature-Key jwt scheme requires a jwt parameter",
            )),
        }
    }
}

/// Select and parse the `Signature-Key` member for `label`. A malformed
/// field, a missing member, an inner list or a scheme that is not a Token
/// are `invalid_signature`.
pub fn parse_signature_key(header: &str, label: &str) -> Result<SignatureKeyMember> {
    let invalid = |m: &str| Error::new(ErrorCode::InvalidSignature, m);
    let dict = parse_dictionary(header).map_err(|_| invalid("malformed Signature-Key"))?;
    match dict.get(label) {
        None => Err(invalid("no Signature-Key member for the signature label")),
        Some(Member::InnerList(_)) => Err(invalid("Signature-Key member is an inner list")),
        Some(Member::Item(item)) => {
            let scheme = item
                .bare_item
                .as_token()
                .ok_or_else(|| invalid("Signature-Key scheme must be a token"))?;
            Ok(SignatureKeyMember {
                label: label.to_owned(),
                scheme: scheme.to_owned(),
                params: item.params.clone(),
            })
        }
    }
}

/// False only if `header` is a valid Dictionary without a member for `label`.
pub fn has_member(header: &str, label: &str) -> bool {
    parse_dictionary(header).map_or(true, |d| d.contains_key(label))
}

/// Build `label=jwt;jwt="<token>"`.
pub fn build_jwt_signature_key(label: &str, jwt: &str) -> String {
    let mut item = Item::new(BareItem::Token("jwt".into()));
    item.params.insert("jwt", BareItem::String(jwt.to_owned()));
    let mut dict = Dictionary::default();
    dict.insert(label, Member::Item(item));
    dict.serialize()
}
