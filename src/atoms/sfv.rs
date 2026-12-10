//! RFC 8941 Structured Field Values, limited to what AAuth needs:
//! Dictionaries, Lists, Inner Lists, Items and Parameters, with all bare
//! item types.

use crate::atoms::encoding::{b64_decode, b64_encode};
use std::fmt::Write as _;

/// A bare item (RFC 8941 Section 3.3).
#[derive(Debug, Clone, PartialEq)]
pub enum BareItem {
    /// Integer.
    Integer(i64),
    /// Decimal.
    Decimal(f64),
    /// String.
    String(String),
    /// Token.
    Token(String),
    /// Byte Sequence, encoded on the wire as `:base64:` with padding.
    ByteSequence(Vec<u8>),
    /// Boolean.
    Boolean(bool),
}

impl BareItem {
    /// The value if this is a String.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }
    /// The value if this is a Token.
    pub fn as_token(&self) -> Option<&str> {
        match self {
            Self::Token(s) => Some(s),
            _ => None,
        }
    }
    /// The value if this is an Integer.
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            Self::Integer(i) => Some(*i),
            _ => None,
        }
    }
    /// The value if this is a Byte Sequence.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::ByteSequence(b) => Some(b),
            _ => None,
        }
    }
}

/// Ordered parameters (RFC 8941 Section 3.1.2).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Parameters(Vec<(String, BareItem)>);

impl Parameters {
    /// Look up a parameter.
    pub fn get(&self, key: &str) -> Option<&BareItem> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    /// Insert or overwrite a parameter, keeping its position.
    pub fn insert(&mut self, key: impl Into<String>, value: BareItem) {
        let key = key.into();
        match self.0.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = value,
            None => self.0.push((key, value)),
        }
    }
    /// Iterate in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &BareItem)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }
    /// True if there are no parameters.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// An Item: a bare item with parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// The bare item.
    pub bare_item: BareItem,
    /// Its parameters.
    pub params: Parameters,
}

impl Item {
    /// An item without parameters.
    pub fn new(bare_item: BareItem) -> Self {
        Self {
            bare_item,
            params: Parameters::default(),
        }
    }
}

/// An Inner List with parameters.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InnerList {
    /// The items.
    pub items: Vec<Item>,
    /// The list parameters.
    pub params: Parameters,
}

/// A Dictionary member value.
#[derive(Debug, Clone, PartialEq)]
pub enum Member {
    /// An Item.
    Item(Item),
    /// An Inner List.
    InnerList(InnerList),
}

/// An ordered Dictionary (RFC 8941 Section 3.2).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Dictionary(Vec<(String, Member)>);

impl Dictionary {
    /// Look up a member.
    pub fn get(&self, key: &str) -> Option<&Member> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    /// True if a member with this key exists.
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    /// Insert or overwrite a member, keeping its position.
    pub fn insert(&mut self, key: impl Into<String>, value: Member) {
        let key = key.into();
        match self.0.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = value,
            None => self.0.push((key, value)),
        }
    }
    /// Iterate in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Member)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }
    /// Number of members.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Serialize (RFC 8941 Section 4.1.2).
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        for (i, (key, member)) in self.0.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(key);
            match member {
                Member::Item(item) if item.bare_item == BareItem::Boolean(true) => {
                    serialize_params(&item.params, &mut out);
                }
                Member::Item(item) => {
                    out.push('=');
                    serialize_item(item, &mut out);
                }
                Member::InnerList(list) => {
                    out.push('=');
                    serialize_inner_list(list, &mut out);
                }
            }
        }
        out
    }
}

/// A structured field parse error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("structured field parse error: {0}")]
pub struct ParseError(&'static str);

/// Parse a Dictionary field value (RFC 8941 Section 4.2.2).
pub fn parse_dictionary(input: &str) -> Result<Dictionary, ParseError> {
    if !input.is_ascii() {
        return Err(ParseError("non-ASCII input"));
    }
    let mut p = Parser {
        s: input.as_bytes(),
        pos: 0,
    };
    p.skip_sp();
    let mut dict = Dictionary::default();
    while !p.eof() {
        let key = p.key()?;
        let member = if p.peek() == Some(b'=') {
            p.pos += 1;
            p.item_or_inner_list()?
        } else {
            Member::Item(Item {
                bare_item: BareItem::Boolean(true),
                params: p.parameters()?,
            })
        };
        dict.insert(key, member);
        p.skip_ows();
        if p.eof() {
            break;
        }
        if p.peek() != Some(b',') {
            return Err(ParseError("expected comma between members"));
        }
        p.pos += 1;
        p.skip_ows();
        if p.eof() {
            return Err(ParseError("trailing comma"));
        }
    }
    Ok(dict)
}

/// Parse a List field value (RFC 8941 Section 4.2.1).
pub fn parse_list(input: &str) -> Result<Vec<Member>, ParseError> {
    if !input.is_ascii() {
        return Err(ParseError("non-ASCII input"));
    }
    let mut p = Parser {
        s: input.as_bytes(),
        pos: 0,
    };
    p.skip_sp();
    let mut list = Vec::new();
    while !p.eof() {
        list.push(p.item_or_inner_list()?);
        p.skip_ows();
        if p.eof() {
            break;
        }
        if p.peek() != Some(b',') {
            return Err(ParseError("expected comma between members"));
        }
        p.pos += 1;
        p.skip_ows();
        if p.eof() {
            return Err(ParseError("trailing comma"));
        }
    }
    Ok(list)
}

/// Serialize a List (RFC 8941 Section 4.1.1).
pub fn serialize_list(list: &[Member]) -> String {
    let mut out = String::new();
    for (i, member) in list.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        match member {
            Member::Item(item) => serialize_item(item, &mut out),
            Member::InnerList(inner) => serialize_inner_list(inner, &mut out),
        }
    }
    out
}

/// True if `value` can be serialized as a Token (RFC 8941 Section 3.3.4).
pub fn is_token(value: &str) -> bool {
    let mut bytes = value.bytes();
    match bytes.next() {
        Some(c) if c.is_ascii_alphabetic() || c == b'*' => {}
        _ => return false,
    }
    bytes.all(|c| is_tchar(c) || c == b':' || c == b'/')
}

/// True if `value` can be serialized as a String (printable ASCII).
pub fn is_sf_string(value: &str) -> bool {
    value.bytes().all(|c| (0x20..=0x7e).contains(&c))
}

/// Serialize a bare item.
pub fn serialize_bare_item(item: &BareItem, out: &mut String) {
    match item {
        BareItem::Integer(i) => {
            let _ = write!(out, "{i}");
        }
        BareItem::Decimal(d) => {
            let text = format!("{d:.3}");
            let trimmed = text.trim_end_matches('0');
            out.push_str(trimmed);
            if trimmed.ends_with('.') {
                out.push('0');
            }
        }
        BareItem::String(s) => {
            out.push('"');
            for c in s.chars() {
                if c == '"' || c == '\\' {
                    out.push('\\');
                }
                out.push(c);
            }
            out.push('"');
        }
        BareItem::Token(t) => out.push_str(t),
        BareItem::ByteSequence(b) => {
            out.push(':');
            out.push_str(&b64_encode(b));
            out.push(':');
        }
        BareItem::Boolean(b) => out.push_str(if *b { "?1" } else { "?0" }),
    }
}

/// Serialize parameters.
pub fn serialize_params(params: &Parameters, out: &mut String) {
    for (key, value) in params.iter() {
        out.push(';');
        out.push_str(key);
        if *value != BareItem::Boolean(true) {
            out.push('=');
            serialize_bare_item(value, out);
        }
    }
}

/// Serialize an item.
pub fn serialize_item(item: &Item, out: &mut String) {
    serialize_bare_item(&item.bare_item, out);
    serialize_params(&item.params, out);
}

/// Serialize an inner list.
pub fn serialize_inner_list(list: &InnerList, out: &mut String) {
    out.push('(');
    for (i, item) in list.items.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        serialize_item(item, out);
    }
    out.push(')');
    serialize_params(&list.params, out);
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
}

fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }
    fn eof(&self) -> bool {
        self.pos >= self.s.len()
    }
    fn skip_sp(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }
    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }
    fn text(&self, start: usize) -> String {
        String::from_utf8_lossy(&self.s[start..self.pos]).into_owned()
    }

    fn key(&mut self) -> Result<String, ParseError> {
        match self.peek() {
            Some(c) if c.is_ascii_lowercase() || c == b'*' => {}
            _ => return Err(ParseError("invalid key")),
        }
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(c, b'_' | b'-' | b'.' | b'*')
            {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(self.text(start))
    }

    fn parameters(&mut self) -> Result<Parameters, ParseError> {
        let mut params = Parameters::default();
        while self.peek() == Some(b';') {
            self.pos += 1;
            self.skip_sp();
            let key = self.key()?;
            let value = if self.peek() == Some(b'=') {
                self.pos += 1;
                self.bare_item()?
            } else {
                BareItem::Boolean(true)
            };
            params.insert(key, value);
        }
        Ok(params)
    }

    fn item_or_inner_list(&mut self) -> Result<Member, ParseError> {
        if self.peek() == Some(b'(') {
            self.inner_list().map(Member::InnerList)
        } else {
            self.item().map(Member::Item)
        }
    }

    fn item(&mut self) -> Result<Item, ParseError> {
        let bare_item = self.bare_item()?;
        let params = self.parameters()?;
        Ok(Item { bare_item, params })
    }

    fn inner_list(&mut self) -> Result<InnerList, ParseError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_sp();
            if self.peek() == Some(b')') {
                self.pos += 1;
                let params = self.parameters()?;
                return Ok(InnerList { items, params });
            }
            items.push(self.item()?);
            if !matches!(self.peek(), Some(b' ' | b')')) {
                return Err(ParseError("invalid inner list"));
            }
        }
    }

    fn bare_item(&mut self) -> Result<BareItem, ParseError> {
        match self.peek() {
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'"') => self.string(),
            Some(b':') => self.byte_sequence(),
            Some(b'?') => self.boolean(),
            Some(c) if c.is_ascii_alphabetic() || c == b'*' => Ok(self.token()),
            _ => Err(ParseError("invalid bare item")),
        }
    }

    fn number(&mut self) -> Result<BareItem, ParseError> {
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        if !matches!(self.peek(), Some(b'0'..=b'9')) {
            return Err(ParseError("invalid number"));
        }
        let start = self.pos;
        let mut decimal = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else if c == b'.' && !decimal {
                if self.pos - start > 12 {
                    return Err(ParseError("decimal integer part too long"));
                }
                decimal = true;
                self.pos += 1;
            } else {
                break;
            }
            let len = self.pos - start;
            if (!decimal && len > 15) || (decimal && len > 16) {
                return Err(ParseError("number too long"));
            }
        }
        let text = self.text(start);
        if decimal {
            let frac = text.split('.').nth(1).unwrap_or("");
            if frac.is_empty() || frac.len() > 3 {
                return Err(ParseError("invalid decimal"));
            }
            let value: f64 = text.parse().map_err(|_| ParseError("invalid decimal"))?;
            Ok(BareItem::Decimal(if negative { -value } else { value }))
        } else {
            let value: i64 = text.parse().map_err(|_| ParseError("invalid integer"))?;
            Ok(BareItem::Integer(if negative { -value } else { value }))
        }
    }

    fn string(&mut self) -> Result<BareItem, ParseError> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err(ParseError("unterminated string")),
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(c @ (b'"' | b'\\')) => {
                            out.push(char::from(c));
                            self.pos += 1;
                        }
                        _ => return Err(ParseError("invalid string escape")),
                    }
                }
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(BareItem::String(out));
                }
                Some(c) if (0x20..=0x7e).contains(&c) => {
                    out.push(char::from(c));
                    self.pos += 1;
                }
                Some(_) => return Err(ParseError("invalid string character")),
            }
        }
    }

    fn token(&mut self) -> BareItem {
        let start = self.pos;
        self.pos += 1;
        while let Some(c) = self.peek() {
            if is_tchar(c) || c == b':' || c == b'/' {
                self.pos += 1;
            } else {
                break;
            }
        }
        BareItem::Token(self.text(start))
    }

    fn byte_sequence(&mut self) -> Result<BareItem, ParseError> {
        self.pos += 1;
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == b':' {
                break;
            }
            if c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=') {
                self.pos += 1;
            } else {
                return Err(ParseError("invalid byte sequence character"));
            }
        }
        if self.peek() != Some(b':') {
            return Err(ParseError("unterminated byte sequence"));
        }
        let text = self.text(start);
        self.pos += 1;
        b64_decode(&text)
            .map(BareItem::ByteSequence)
            .ok_or(ParseError("invalid byte sequence"))
    }

    fn boolean(&mut self) -> Result<BareItem, ParseError> {
        self.pos += 1;
        let value = match self.peek() {
            Some(b'1') => true,
            Some(b'0') => false,
            _ => return Err(ParseError("invalid boolean")),
        };
        self.pos += 1;
        Ok(BareItem::Boolean(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_signature_key_member() {
        let d = parse_dictionary(r#"sig=jwt; jwt="a.b.c";cache"#).unwrap();
        let Some(Member::Item(item)) = d.get("sig") else {
            panic!("item expected")
        };
        assert_eq!(item.bare_item.as_token(), Some("jwt"));
        assert_eq!(
            item.params.get("jwt").and_then(BareItem::as_str),
            Some("a.b.c")
        );
        assert_eq!(item.params.get("cache"), Some(&BareItem::Boolean(true)));
    }

    #[test]
    fn parses_inner_list_and_round_trips() {
        let text = r#"sig=("@method" "@authority" "@path" "signature-key");created=1791275958"#;
        let d = parse_dictionary(text).unwrap();
        assert_eq!(d.serialize(), text);
    }

    #[test]
    fn byte_sequence_is_standard_base64() {
        let d = parse_dictionary("sig=:+/8=:").unwrap();
        let Some(Member::Item(item)) = d.get("sig") else {
            panic!()
        };
        assert_eq!(item.bare_item.as_bytes(), Some(&[0xfb, 0xff][..]));
        assert!(parse_dictionary("sig=:-_8:").is_err());
        assert!(parse_dictionary("sig=:+/8:").is_err());
    }

    #[test]
    fn numbers_booleans_and_bare_keys() {
        let d = parse_dictionary("a=1, b=-2.5, c=?0, d, e=tok/x:y").unwrap();
        assert_eq!(d.len(), 5);
        assert_eq!(d.serialize(), "a=1, b=-2.5, c=?0, d, e=tok/x:y");
        assert!(parse_dictionary("a=1234567890123456").is_err());
        assert!(parse_dictionary("a=1.2345").is_err());
    }

    #[test]
    fn rejects_malformed_input() {
        for bad in [
            "A=1",
            "a=1,",
            "a=1 b=2",
            "a=\"unterminated",
            "a=(1 2",
            "a=\u{e9}",
            "a=\"x\\y\"",
            "a=?2",
            "a=(1)x",
        ] {
            assert!(parse_dictionary(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn duplicate_keys_overwrite() {
        let d = parse_dictionary("a=1, b=2, a=3").unwrap();
        assert_eq!(d.serialize(), "a=3, b=2");
    }
}
