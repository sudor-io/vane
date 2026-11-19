//! Insertion-point algebra.
//!
//! An insertion point is `(kind, name, base_value, byte-range into the request)`.
//! Everything a check does to mutate a request reduces to
//! [`crate::http::Request::splice`] over these ranges. Derivation from a
//! parsed request is a pure function (Phase 2 builds the full derivation;
//! Phase 0 fixes the types).

use crate::http::Request;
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
}

impl InsertionPoint {
    /// Build the payload-bearing request for `base` by splicing `payload`
    /// into this point's range.
    pub fn build_request(&self, base: &Request, payload: &[u8]) -> Request {
        base.splice(self.range.clone(), payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn insertion_point_splices() {
        let url = url::Url::parse("http://x.test/search?q=original").unwrap();
        let raw = b"GET /search?q=original HTTP/1.1\r\nHost: x.test\r\n\r\n";
        let base = Request::from_raw(url, Bytes::from_static(raw));
        let start = raw.windows(6).position(|w| w == b"origin").unwrap();
        let ip = InsertionPoint {
            kind: InsertionKind::ParamUrl,
            name: "q".into(),
            base_value: b"original".to_vec(),
            range: start..start + 8,
        };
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
