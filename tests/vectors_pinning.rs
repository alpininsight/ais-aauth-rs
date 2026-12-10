//! The aauth-go v0.3.0 vectors are verbatim copies: the loader pins match
//! SHA256SUMS and the license file is present.
mod common;

use sha2::{Digest, Sha256};

#[test]
fn sha256sums_file_matches_loader_pins() {
    let sums = std::fs::read_to_string(common::vector_dir().join("SHA256SUMS")).unwrap();
    let mut listed = 0;
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let (digest, name) = line.split_once("  ").expect("sha256sum format");
        let pinned = common::SHA256
            .iter()
            .find(|(n, _)| *n == name)
            .expect("pinned");
        assert_eq!(pinned.1, digest, "{name}");
        listed += 1;
    }
    assert_eq!(listed, common::SHA256.len());
}

#[test]
fn every_vector_file_matches_its_pin() {
    for (name, digest) in common::SHA256 {
        let raw = std::fs::read(common::vector_dir().join(name)).unwrap();
        assert_eq!(
            common::hex(Sha256::digest(&raw).as_slice()),
            digest,
            "{name}"
        );
        assert!(!common::cases(name).is_empty());
    }
}

#[test]
fn vectors_carry_their_mit_license() {
    let license = std::fs::read_to_string(common::vector_dir().join("LICENSE")).unwrap();
    assert!(license.contains("MIT"));
    assert!(license.contains("AAuth"));
}
