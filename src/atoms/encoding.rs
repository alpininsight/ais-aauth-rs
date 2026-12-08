//! Base64 helpers: base64url without padding (JOSE) and standard base64
//! with padding (RFC 8941 Byte Sequences).

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

/// Encode as base64url without padding (RFC 7515 Section 2).
pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode base64url without padding. Padding and the standard alphabet are rejected.
pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// Encode as standard base64 with padding (RFC 4648 Section 4).
pub fn b64_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Decode standard base64 with canonical padding. The base64url alphabet is rejected.
pub fn b64_decode(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}
