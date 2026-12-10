//! `Content-Digest` (RFC 9530).

use crate::atoms::encoding::b64_encode;
use crate::atoms::sfv::{Member, parse_dictionary};
use sha2::{Digest, Sha256, Sha512};

/// The `Content-Digest` value for a body, using SHA-256.
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", b64_encode(Sha256::digest(body).as_slice()))
}

/// Check a `Content-Digest` value against a body. Every `sha-256` and
/// `sha-512` member must match and at least one must be present.
pub fn verify_content_digest(header: &str, body: &[u8]) -> bool {
    let Ok(dict) = parse_dictionary(header) else {
        return false;
    };
    let mut checked = false;
    for (alg, member) in dict.iter() {
        let expected: Vec<u8> = match alg {
            "sha-256" => Sha256::digest(body).to_vec(),
            "sha-512" => Sha512::digest(body).to_vec(),
            _ => continue,
        };
        let Member::Item(item) = member else {
            return false;
        };
        if item.bare_item.as_bytes() != Some(expected.as_slice()) {
            return false;
        }
        checked = true;
    }
    checked
}
