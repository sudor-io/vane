//! Insertion-point algebra.
//!
//! An insertion point is `(kind, name, base_value, byte-range into the request)`.
//! Everything a check does to mutate a request reduces to
//! [`crate::http::Request::splice`] over these ranges. Derivation
//! ([`derive_insertion_points`]) is a pure function of (request, config).

use crate::http::Request;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsertionKind {
    ParamUrl,
    ParamBody,
    ParamCookie,
    ParamJson,
    ParamXml,
    ParamXmlAttribute,
    ParamMultipart,
    ParamNameUrl,
    ParamNameBody,
    Header,
    EntireBody,
    UrlPathFilename,
    UrlPathFolder,
    GraphQl,
    UserProvided,
    ExtensionProvided,
}

impl InsertionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            InsertionKind::ParamUrl => "param_url",
            InsertionKind::ParamBody => "param_body",
            InsertionKind::ParamCookie => "param_cookie",
            InsertionKind::ParamJson => "param_json",
            InsertionKind::ParamXml => "param_xml",
            InsertionKind::ParamXmlAttribute => "param_xml_attr",
            InsertionKind::ParamMultipart => "param_multipart",
            InsertionKind::ParamNameUrl => "param_name_url",
            InsertionKind::ParamNameBody => "param_name_body",
            InsertionKind::Header => "header",
            InsertionKind::EntireBody => "entire_body",
            InsertionKind::UrlPathFilename => "url_path_filename",
            InsertionKind::UrlPathFolder => "url_path_folder",
            InsertionKind::GraphQl => "graphql",
            InsertionKind::UserProvided => "user_provided",
            InsertionKind::ExtensionProvided => "extension_provided",
        }
    }

    pub fn from_config_name(s: &str) -> Option<Self> {
        Some(match s {
            "param_url" => Self::ParamUrl,
            "param_body" => Self::ParamBody,
            "param_cookie" => Self::ParamCookie,
            "param_json" => Self::ParamJson,
            "param_xml" => Self::ParamXml,
            "param_xml_attr" => Self::ParamXmlAttribute,
            "param_multipart" => Self::ParamMultipart,
            "param_name_url" => Self::ParamNameUrl,
            "param_name_body" => Self::ParamNameBody,
            "header" => Self::Header,
            "entire_body" => Self::EntireBody,
            "url_path_filename" => Self::UrlPathFilename,
            "url_path_folder" => Self::UrlPathFolder,
            "graphql" => Self::GraphQl,
            "user_provided" => Self::UserProvided,
            "extension_provided" => Self::ExtensionProvided,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct InsertionPoint {
    pub kind: InsertionKind,
    pub name: String,
    /// The original value occupying the range (kept for evidence and restores).
    pub base_value: Vec<u8>,
    /// Byte offsets into the base request's raw bytes.
    pub range: Range<usize>,
    /// Bytes emitted immediately before the payload. Ordinary splice points
    /// leave this empty; location-swapping points append `<sep><name>=` to a
    /// location that did not already carry the parameter.
    pub prefix: Vec<u8>,
    /// Bytes emitted immediately after the payload (e.g. the `\r\n` that
    /// terminates a synthesised header line).
    pub suffix: Vec<u8>,
    /// When set, `build_request` introduces a form body (adding a form
    /// `Content-Type` header) so a parameter can be swapped into a request
    /// that had no body to begin with.
    pub create_form_body: bool,
    /// The application stores this value as base64: the payload is encoded
    /// the same way. `base_value` holds the decoded text.
    pub base64: bool,
}

/// `value` decoded, if it is base64 of readable text. Ordinary words can be
/// valid base64 too, but then decode to unreadable bytes.
fn base64_text(value: &[u8]) -> Option<Vec<u8>> {
    let value = percent_decoded(value);
    let bare = value.trim_ascii_end();
    let unpadded = bare.len() - bare.iter().rev().take_while(|b| **b == b'=').count();
    if unpadded < 6 || (bare.len() != unpadded && !bare.len().is_multiple_of(4)) {
        return None;
    }
    let text = STANDARD_NO_PAD.decode(&bare[..unpadded]).ok()?;
    text.iter()
        .all(|b| (b' '..0x7f).contains(b))
        .then_some(text)
}

/// Replace `%XX`; everything else, `+` included, stays.
fn percent_decoded(value: &[u8]) -> Vec<u8> {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        match (value[i], hex(value.get(i + 1)), hex(value.get(i + 2))) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                i += 3;
            }
            (byte, ..) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    out
}

impl InsertionPoint {
    /// The original value as text a payload can be appended to. Form encoding
    /// writes a space as `+`, which would otherwise be taken for a plus sign
    /// when the payload is encoded; `%XX` escapes are kept as they are. JSON
    /// strings come without quotes and escapes.
    pub fn original_text(&self) -> String {
        let text = String::from_utf8_lossy(&self.base_value).into_owned();
        if self.base64 {
            return text;
        }
        match self.kind {
            InsertionKind::ParamUrl | InsertionKind::ParamBody => text.replace('+', "%20"),
            InsertionKind::ParamJson => match serde_json::from_str(&text) {
                Ok(serde_json::Value::String(value)) => value,
                _ => text,
            },
            _ => text,
        }
    }

    /// An ordinary point: the payload replaces `range`.
    pub fn splice(
        kind: InsertionKind,
        name: impl Into<String>,
        base_value: Vec<u8>,
        range: Range<usize>,
    ) -> Self {
        Self {
            kind,
            name: name.into(),
            base_value,
            range,
            prefix: Vec::new(),
            suffix: Vec::new(),
            create_form_body: false,
            base64: false,
        }
    }

    /// A location-swapping point: `<prefix><payload>` is inserted at `position`
    /// (an empty range), optionally creating a form body first.
    pub fn appended(
        kind: InsertionKind,
        name: impl Into<String>,
        position: usize,
        prefix: Vec<u8>,
        create_form_body: bool,
    ) -> Self {
        Self {
            kind,
            name: name.into(),
            base_value: Vec::new(),
            range: position..position,
            prefix,
            suffix: Vec::new(),
            create_form_body,
            base64: false,
        }
    }

    /// A synthesised header line: `<prefix><payload><suffix>` inserted at
    /// `position` (normally the start of the head's terminating CRLF, with
    /// `suffix = "\r\n"` so the blank line that ends the head survives).
    pub fn added_header(
        kind: InsertionKind,
        name: impl Into<String>,
        position: usize,
        prefix: Vec<u8>,
    ) -> Self {
        Self {
            kind,
            name: name.into(),
            base_value: Vec::new(),
            range: position..position,
            prefix,
            suffix: b"\r\n".to_vec(),
            create_form_body: false,
            base64: false,
        }
    }

    /// The same place, with payloads encoded as base64, if that is how the
    /// application keeps this value.
    pub fn in_base64(&self) -> Option<Self> {
        use InsertionKind::{ParamBody, ParamCookie, ParamUrl};
        if self.base64 || !matches!(self.kind, ParamUrl | ParamBody | ParamCookie) {
            return None;
        }
        Some(Self {
            name: format!("{}@base64", self.name),
            base_value: base64_text(&self.base_value)?,
            base64: true,
            ..self.clone()
        })
    }

    /// Build the payload-bearing request for `base` by splicing `payload`
    /// (with this point's prefix) into its range.
    pub fn build_request(&self, base: &Request, payload: &[u8]) -> Request {
        let mut request = self.with_payload(base, payload);
        // Points inside a cookie's value have another kind.
        if self.kind == InsertionKind::ParamCookie || base.header("cookie").is_some() {
            request.mark_tampered_cookies(base);
        }
        request
    }

    fn with_payload(&self, base: &Request, payload: &[u8]) -> Request {
        let encoded;
        let payload = if self.base64 {
            // Payloads arrive encoded for their place in the request.
            encoded = STANDARD
                .encode(percent_decoded(payload))
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D");
            encoded.as_bytes()
        } else {
            payload
        };
        let mut injected =
            Vec::with_capacity(self.prefix.len() + payload.len() + self.suffix.len());
        injected.extend_from_slice(&self.prefix);
        injected.extend_from_slice(payload);
        injected.extend_from_slice(&self.suffix);
        if self.create_form_body {
            return build_with_form_body(base, &injected);
        }
        base.splice(self.range.clone(), &injected)
    }
}

/// Introduce a form body carrying `body` into a request that had none, adding
/// the `Content-Type` header so the server parses it. Used by location
/// swapping on requests without an existing body.
fn build_with_form_body(base: &Request, body: &[u8]) -> Request {
    let raw = base.raw();
    let head = base.parsed().head.clone();
    // `head.end` is just past the terminating CRLFCRLF; insert the header
    // between the two CRLFs and append the body after the head.
    let insert_at = head.end.saturating_sub(2).min(raw.len());
    let mut out = Vec::with_capacity(raw.len() + 60 + body.len());
    out.extend_from_slice(&raw[..insert_at]);
    out.extend_from_slice(b"Content-Type: application/x-www-form-urlencoded\r\n");
    out.extend_from_slice(&raw[insert_at..]);
    out.extend_from_slice(body);
    Request::from_raw(base.url.clone(), bytes::Bytes::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn base64_values_get_base64_payloads() {
        let url = url::Url::parse("http://x.test/?u=YWRtaW4%3D").unwrap();
        let base = Request::get(url);
        let point = |value: &[u8]| {
            let at = base.raw().windows(2).position(|w| w == b"u=").unwrap() + 2;
            InsertionPoint::splice(InsertionKind::ParamUrl, "u", value.to_vec(), at..at + 10)
        };
        let inside = point(b"YWRtaW4%3D").in_base64().expect("readable text");
        assert_eq!(inside.original_text(), "admin");
        let built = inside.build_request(&base, b"admin'%20--%20");
        assert_eq!(built.parsed().target, "/?u=YWRtaW4nIC0tIA%3D%3D");
        for plain in [
            "admin",
            "password",
            "12345678",
            "index.php",
            "YWRtaW4=x",
            "",
        ] {
            assert!(point(plain.as_bytes()).in_base64().is_none(), "{plain}");
        }
    }

    #[test]
    fn a_payload_in_a_cookie_is_marked() {
        let url = url::Url::parse("http://x.test/").unwrap();
        let raw = b"GET / HTTP/1.1\r\nHost: x.test\r\nCookie: a=1; b=2\r\n\r\n";
        let base = Request::from_raw(url, Bytes::from_static(raw));
        let at = raw.windows(4).position(|w| w == b"; b=").unwrap() + 4;
        let kind = InsertionKind::ParamCookie;
        let built =
            InsertionPoint::splice(kind, "b", b"2".to_vec(), at..at + 1).build_request(&base, b"x");
        assert_eq!(built.tampered_cookies(), ["b"]);
        assert!(base.tampered_cookies().is_empty());
        let rewritten = built.with_raw(built.raw().clone());
        assert_eq!(rewritten.tampered_cookies(), ["b"]);
    }

    #[test]
    fn insertion_point_splices() {
        let url = url::Url::parse("http://x.test/search?q=original").unwrap();
        let raw = b"GET /search?q=original HTTP/1.1\r\nHost: x.test\r\n\r\n";
        let base = Request::from_raw(url, Bytes::from_static(raw));
        let start = raw.windows(6).position(|w| w == b"origin").unwrap();
        let ip = InsertionPoint::splice(
            InsertionKind::ParamUrl,
            "q",
            b"original".to_vec(),
            start..start + 8,
        );
        let built = ip.build_request(&base, b"<script>");
        let text = String::from_utf8_lossy(built.raw());
        assert!(text.contains("/search?q=<script>"));
        assert!(!text.contains("original"));
    }

    #[test]
    fn kind_config_roundtrip() {
        for k in [
            InsertionKind::ParamUrl,
            InsertionKind::ParamJson,
            InsertionKind::EntireBody,
            InsertionKind::UrlPathFolder,
            InsertionKind::GraphQl,
        ] {
            assert_eq!(InsertionKind::from_config_name(k.as_str()), Some(k));
        }
        assert_eq!(InsertionKind::from_config_name("nope"), None);
    }
}
