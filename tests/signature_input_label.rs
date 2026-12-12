//! `signature_input_label`, the counterpart of `signature_input_label()` in
//! aauth-signing 0.3.0: the single signature label of a `Signature-Input`
//! header.

use ais_aauth::{ErrorCode, signature_input_label};

fn assert_invalid(header: &str) {
    let err = signature_input_label(header).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidSignature, "{header:?}");
}

#[test]
fn returns_the_default_label() {
    assert_eq!(
        signature_input_label(r#"sig=("@method" "@authority" "@path");created=1800000000"#)
            .unwrap(),
        "sig"
    );
}

#[test]
fn returns_a_custom_label() {
    for label in ["agent", "sig1"] {
        let header = format!(r#"{label}=("@method");created=1800000000"#);
        assert_eq!(signature_input_label(&header).unwrap(), label);
    }
}

#[test]
fn rejects_more_than_one_member() {
    assert_invalid(r#"a=("@method"), b=("@path")"#);
    assert_invalid(r#"sig=("@method");created=1, other=("@path");created=1"#);
    assert_invalid(r#"other=("@path");created=1, sig=("@method");created=1"#);
}

#[test]
fn rejects_a_missing_or_empty_header() {
    assert_invalid("");
    assert_invalid("   ");
}

#[test]
fn rejects_a_malformed_header() {
    for header in [
        "sig",
        r#"=("@method")"#,
        r#"sig=("@method""#,
        r#"SIG=("@method")"#,
        r#"sig="@method""#,
    ] {
        assert_invalid(header);
    }
}
