//! The `Accept-Signature` response header (RFC 9421 Section 5.1, with the
//! `sigkey` parameter of draft-hardt-httpbis-signature-key-09).
//!
//! Example: `sig=("@method" "@authority" "@path" "signature-key");sigkey=jkt`.

use crate::atoms::error::{Error, ErrorCode, Result};
use crate::atoms::sfv::{BareItem, Dictionary, InnerList, Item, Member, parse_dictionary};

/// The response header name.
pub const ACCEPT_SIGNATURE: &str = "Accept-Signature";

/// `sigkey=jkt`: a pseudonymous key (`hwk` or `jkt-jwt`).
pub const SIGKEY_JKT: &str = "jkt";
/// `sigkey=uri`: an identified key (`jwks_uri` or `jwt`).
pub const SIGKEY_URI: &str = "uri";
/// `sigkey=x509`: a certificate.
pub const SIGKEY_X509: &str = "x509";

/// The default covered components a resource asks for.
pub const DEFAULT_ACCEPT_COMPONENTS: [&str; 4] =
    ["@method", "@authority", "@path", "signature-key"];

/// One member of `Accept-Signature`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptSignature {
    /// The label the signer should use.
    pub label: String,
    /// The components to cover.
    pub components: Vec<String>,
    /// The `sigkey` parameter (`jkt`, `uri`, `x509` or an extension).
    pub sigkey: Option<String>,
    /// The `alg` parameter (an RFC 9421 algorithm name).
    pub alg: Option<String>,
    /// The `keyid` parameter.
    pub keyid: Option<String>,
}

impl AcceptSignature {
    /// `label=(components...);sigkey=<sigkey>`.
    pub fn new(label: &str, components: &[&str], sigkey: &str) -> Self {
        Self {
            label: label.into(),
            components: components.iter().map(|c| (*c).to_owned()).collect(),
            sigkey: Some(sigkey.into()),
            alg: None,
            keyid: None,
        }
    }

    /// Ask for one algorithm.
    pub fn with_alg(mut self, alg: &str) -> Self {
        self.alg = Some(alg.into());
        self
    }
}

/// Serialize `Accept-Signature` members.
pub fn build_accept_signature(members: &[AcceptSignature]) -> Result<String> {
    let mut dict = Dictionary::default();
    for m in members {
        let mut list = InnerList {
            items: m
                .components
                .iter()
                .map(|c| Item::new(BareItem::String(c.clone())))
                .collect(),
            ..InnerList::default()
        };
        if let Some(alg) = &m.alg {
            list.params.insert("alg", BareItem::String(alg.clone()));
        }
        if let Some(keyid) = &m.keyid {
            list.params.insert("keyid", BareItem::String(keyid.clone()));
        }
        if let Some(sigkey) = &m.sigkey {
            if !crate::atoms::sfv::is_token(sigkey) {
                return Err(Error::new(
                    ErrorCode::InvalidRequest,
                    "sigkey must be a token",
                ));
            }
            list.params
                .insert("sigkey", BareItem::Token(sigkey.clone()));
        }
        dict.insert(m.label.clone(), Member::InnerList(list));
    }
    Ok(dict.serialize())
}

/// Parse `Accept-Signature`. Members that are not inner lists of strings
/// make the header invalid (`invalid_request`).
pub fn parse_accept_signature(value: &str) -> Result<Vec<AcceptSignature>> {
    let bad = |m: &str| Error::new(ErrorCode::InvalidRequest, m);
    let dict = parse_dictionary(value.trim()).map_err(|_| bad("malformed Accept-Signature"))?;
    let mut out = Vec::new();
    for (label, member) in dict.iter() {
        let Member::InnerList(list) = member else {
            return Err(bad("Accept-Signature member must be an inner list"));
        };
        let components = list
            .items
            .iter()
            .map(|i| i.bare_item.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad("Accept-Signature components must be strings"))?;
        let text = |name: &str| match list.params.get(name) {
            Some(BareItem::String(s) | BareItem::Token(s)) => Some(s.clone()),
            _ => None,
        };
        out.push(AcceptSignature {
            label: label.to_owned(),
            components,
            sigkey: text("sigkey"),
            alg: text("alg"),
            keyid: text("keyid"),
        });
    }
    Ok(out)
}
