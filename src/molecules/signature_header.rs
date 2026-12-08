//! The `Signature` field (RFC 9421 Section 4.2).
//!
//! Each member is an RFC 8941 Byte Sequence: standard base64 with padding
//! between colons, for example `sig=:+/8=:`. base64url is not accepted.

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::sfv::{BareItem, Dictionary, Item, Member, parse_dictionary};

/// Build a `Signature` value with one member.
pub fn build_signature_header(label: &str, signature: &[u8]) -> String {
    let mut dict = Dictionary::default();
    dict.insert(
        label,
        Member::Item(Item::new(BareItem::ByteSequence(signature.to_vec()))),
    );
    dict.serialize()
}

/// Read the signature bytes for `label`. Errors are `invalid_signature`.
pub fn parse_signature_header(header: &str, label: &str) -> Result<Vec<u8>> {
    let invalid = |m: &str| Error::new(ErrorCode::InvalidSignature, m);
    let dict = parse_dictionary(header).map_err(|_| invalid("malformed Signature"))?;
    match dict.get(label) {
        Some(Member::Item(item)) => item
            .bare_item
            .as_bytes()
            .map(<[u8]>::to_vec)
            .ok_or_else(|| invalid("Signature member is not a byte sequence")),
        Some(Member::InnerList(_)) => Err(invalid("Signature member is not a byte sequence")),
        None => Err(invalid("no Signature member for the label")),
    }
}
