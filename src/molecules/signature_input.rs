//! `Signature-Input` (RFC 9421 Section 4.1).

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::sfv::{
    BareItem, InnerList, Item, Member, parse_dictionary, serialize_inner_list,
};

/// The signature parameters of one labelled signature.
#[derive(Debug, Clone, PartialEq)]
pub struct SignatureParams {
    label: String,
    list: InnerList,
}

fn invalid(message: &str) -> Error {
    Error::new(ErrorCode::InvalidSignature, message)
}

impl SignatureParams {
    /// Parameters covering `components`, with `created`.
    pub fn new(label: &str, components: &[String], created: i64) -> Self {
        let mut list = InnerList {
            items: components
                .iter()
                .map(|c| Item::new(BareItem::String(c.clone())))
                .collect(),
            ..InnerList::default()
        };
        list.params.insert("created", BareItem::Integer(created));
        Self {
            label: label.to_owned(),
            list,
        }
    }

    /// Add or replace a parameter such as `expires`, `keyid`, `alg`, `nonce` or `tag`.
    pub fn with_param(mut self, name: &str, value: BareItem) -> Self {
        self.list.params.insert(name, value);
        self
    }

    /// The signature label.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The covered component identifiers. Component parameters (such as
    /// `;sf` or `;req`) are not supported and are rejected.
    pub fn components(&self) -> Result<Vec<String>> {
        self.list
            .items
            .iter()
            .map(|item| match (&item.bare_item, item.params.is_empty()) {
                (BareItem::String(s), true) => Ok(s.clone()),
                (BareItem::String(_), false) => {
                    Err(invalid("component parameters are not supported"))
                }
                _ => Err(invalid("covered component must be a string")),
            })
            .collect()
    }

    /// A signature parameter.
    pub fn param(&self, name: &str) -> Option<&BareItem> {
        self.list.params.get(name)
    }

    /// The `created` parameter, if it is an integer.
    pub fn created(&self) -> Option<i64> {
        self.param("created").and_then(BareItem::as_integer)
    }

    /// The `keyid` parameter, if it is a string.
    pub fn keyid(&self) -> Option<&str> {
        self.param("keyid").and_then(BareItem::as_str)
    }

    /// The `alg` parameter, if it is a string.
    pub fn alg(&self) -> Option<&str> {
        self.param("alg").and_then(BareItem::as_str)
    }

    /// The serialized inner list, as used for `@signature-params`.
    pub fn serialize_value(&self) -> String {
        let mut out = String::new();
        serialize_inner_list(&self.list, &mut out);
        out
    }

    /// The `Signature-Input` field value `label=(...)...`.
    pub fn to_header(&self) -> String {
        format!("{}={}", self.label, self.serialize_value())
    }
}

/// Parse `Signature-Input`, which must hold exactly one labelled signature
/// (the same rule as aauth-signing 0.3.0: "Exactly one signature label is
/// supported"). A header with several members is ambiguous for gateway,
/// provider and agent, so it is rejected even when `label` names one of
/// them. If `label` is given it must name that member. Errors are
/// `invalid_signature`.
pub fn parse_signature_input(header: &str, label: Option<&str>) -> Result<SignatureParams> {
    let dict = parse_dictionary(header).map_err(|_| invalid("malformed Signature-Input"))?;
    if dict.len() > 1 {
        return Err(invalid(
            "Signature-Input must contain exactly one signature label",
        ));
    }
    let (label, member) = match label {
        Some(l) => (
            l.to_owned(),
            dict.get(l)
                .ok_or_else(|| invalid("no Signature-Input member for the label"))?,
        ),
        None => dict
            .iter()
            .next()
            .map(|(k, v)| (k.to_owned(), v))
            .ok_or_else(|| invalid("empty Signature-Input"))?,
    };
    match member {
        Member::InnerList(list) => Ok(SignatureParams {
            label,
            list: list.clone(),
        }),
        Member::Item(_) => Err(invalid("Signature-Input member is not an inner list")),
    }
}

/// The single signature label of a `Signature-Input` header, like
/// `signature_input_label()` in aauth-signing 0.3.0. The `Signature-Key` and
/// `Signature` members with this label belong to the signature
/// (draft-hardt-httpbis-signature-key Section 3).
///
/// The header must be a well-formed dictionary with exactly one member,
/// and that member must be an inner list, as [`parse_signature_input`]
/// requires. A missing, empty or malformed header and a header with more
/// than one member are rejected as `invalid_signature`.
///
/// ```
/// use ais_aauth::signature_input_label;
///
/// assert_eq!(signature_input_label(r#"sig=("@method");created=1"#)?, "sig");
/// assert_eq!(signature_input_label(r#"agent=("@method");created=1"#)?, "agent");
/// assert!(signature_input_label(r#"a=("@method"), b=("@path")"#).is_err());
/// # Ok::<(), ais_aauth::Error>(())
/// ```
pub fn signature_input_label(header: &str) -> Result<String> {
    Ok(parse_signature_input(header, None)?.label)
}
