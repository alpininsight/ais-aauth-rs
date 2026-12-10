//! Interaction codes (draft-hardt-oauth-aauth-protocol-11): 8 Crockford
//! base32 symbols (40 bits), shown as `XXXX-XXXX`.

/// The Crockford base32 alphabet (no I, L, O, U).
pub const CROCKFORD32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Encode 5 random bytes as a code `XXXX-XXXX`.
pub fn code_from_bytes(bytes: [u8; 5]) -> String {
    let n = bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    let symbols: String = (0..8)
        .map(|i| char::from(CROCKFORD32[((n >> ((7 - i) * 5)) & 31) as usize]))
        .collect();
    format!("{}-{}", &symbols[..4], &symbols[4..])
}

/// A new random code from the operating system random number generator.
#[cfg(feature = "getrandom")]
pub fn generate_interaction_code() -> crate::atoms::error::Result<String> {
    let mut bytes = [0u8; 5];
    getrandom::fill(&mut bytes).map_err(|_| {
        crate::atoms::error::Error::new(
            crate::atoms::error::ErrorCode::ServerError,
            "random number generator failed",
        )
    })?;
    Ok(code_from_bytes(bytes))
}

/// Canonicalize a code a person typed: drop hyphens, upper-case, fold the
/// Crockford aliases (I and L to 1, O to 0) and insert the hyphen after
/// four symbols. Store generated codes as they are and look up
/// `canonicalize_interaction_code(input)`.
pub fn canonicalize_interaction_code(code: &str) -> String {
    let bare: String = code
        .chars()
        .filter(|c| *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        })
        .collect();
    let split = bare.char_indices().nth(4).map_or(bare.len(), |(i, _)| i);
    format!("{}-{}", &bare[..split], &bare[split..])
}
