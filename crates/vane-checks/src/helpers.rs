//! Shared helpers for checks.

use scraper::{Html, Selector};
use vane_core::check::CheckContext;
use vane_core::http::Response;
use vane_core::{InsertionKind, InsertionPoint};

/// Encode an injected value for the insertion point's syntax so the server
/// decodes exactly `value` at that position:
///
/// | Kind | Encoding |
/// |---|---|
/// | query / form values and names | delimiters `& = + # %XX-less space` percent-encoded (`%`-escapes already in the payload are kept, so pre-encoded payloads stay intentional) |
/// | URL path segments | as query, plus `? #` |
/// | cookie | `; , space` and controls percent-encoded |
/// | header | CR/LF percent-encoded (framing stays intact) |
/// | JSON | quoted JSON string |
/// | XML text / attribute | `& < >` (and quotes in attributes) as entities |
/// | GraphQL argument | GraphQL string escape, then JSON string escape |
/// | entire body, multipart | raw |
pub fn encode_splice(ip: &InsertionPoint, value: &str) -> Vec<u8> {
    match ip.kind {
        InsertionKind::ParamJson => {
            let escaped = json_escape(value);
            format!("\"{escaped}\"").into_bytes()
        }
        InsertionKind::ParamUrl | InsertionKind::ParamBody => {
            percent_encode_except(value, b"&+#").into_bytes()
        }
        InsertionKind::ParamNameUrl | InsertionKind::ParamNameBody => {
            percent_encode_except(value, b"&+#=").into_bytes()
        }
        InsertionKind::UrlPathFilename | InsertionKind::UrlPathFolder => {
            percent_encode_except(value, b"?#&+").into_bytes()
        }
        InsertionKind::ParamCookie => percent_encode_except(value, b";,").into_bytes(),
        InsertionKind::Header => value.replace('\r', "%0d").replace('\n', "%0a").into_bytes(),
        InsertionKind::ParamXml => xml_escape(value, false).into_bytes(),
        InsertionKind::ParamXmlAttribute => xml_escape(value, true).into_bytes(),
        InsertionKind::GraphQl => {
            let graphql = value.replace('\\', "\\\\").replace('"', "\\\"");
            json_escape(&graphql).into_bytes()
        }
        _ => value.as_bytes().to_vec(),
    }
}

/// `payload`, with the original value in front if a shell would otherwise read
/// the parameter as empty (`;…`, `|…`, `&…`, or a `#…` comment).
///
/// Applications pass parameters to commands like `nslookup` or `cat`, which
/// without an argument wait for keyboard input. That request never finishes,
/// and on many servers keeps its whole session locked.
pub fn keep_argument(ip: &InsertionPoint, payload: &str) -> String {
    if !payload.starts_with([';', '|', '&', '#']) {
        return payload.to_string();
    }
    let original = ip.original_text();
    match original.trim() {
        "" => format!("1{payload}"),
        original => format!("{original}{payload}"),
    }
}

/// Percent-encode spaces, control and non-ASCII bytes, and the listed
/// delimiter bytes. `%` is only encoded when it does not start a valid `%XX`
/// escape, so deliberately pre-encoded payloads are sent as authored.
fn percent_encode_except(value: &str, delimiters: &[u8]) -> String {
    let b = value.as_bytes();
    let mut out = String::with_capacity(b.len() + 8);
    for (i, &c) in b.iter().enumerate() {
        let valid_escape = c == b'%'
            && b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
            && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit);
        let encode =
            !(b'!'..0x7f).contains(&c) || delimiters.contains(&c) || (c == b'%' && !valid_escape);
        if encode {
            out.push_str(&format!("%{c:02X}"));
        } else {
            out.push(c as char);
        }
    }
    out
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn xml_escape(value: &str, attribute: bool) -> String {
    let mut out = value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    if attribute {
        out = out.replace('"', "&quot;").replace('\'', "&apos;");
    }
    out
}

#[cfg(test)]
mod encode_tests {
    use super::*;

    fn ip(kind: InsertionKind) -> InsertionPoint {
        InsertionPoint::splice(kind, "p", Vec::new(), 0..0)
    }

    fn enc(kind: InsertionKind, v: &str) -> String {
        String::from_utf8(encode_splice(&ip(kind), v)).unwrap()
    }

    #[test]
    fn query_values_keep_payload_intact_after_decoding() {
        assert_eq!(
            enc(InsertionKind::ParamUrl, "1' AND 'a'='a"),
            "1'%20AND%20'a'='a"
        );
        assert_eq!(enc(InsertionKind::ParamUrl, "a&b+c#d"), "a%26b%2Bc%23d");
        // Pre-encoded traversal stays as authored; a bare % is escaped.
        assert_eq!(enc(InsertionKind::ParamUrl, "..%2fetc"), "..%2fetc");
        assert_eq!(enc(InsertionKind::ParamUrl, "100%"), "100%25");
        assert_eq!(enc(InsertionKind::ParamUrl, "é"), "%C3%A9");
    }

    #[test]
    fn cookie_header_json_xml_graphql() {
        assert_eq!(enc(InsertionKind::ParamCookie, "a;b c"), "a%3Bb%20c");
        assert_eq!(enc(InsertionKind::Header, "a\r\nX: y"), "a%0d%0aX: y");
        assert_eq!(enc(InsertionKind::ParamJson, "a\"b\\"), "\"a\\\"b\\\\\"");
        assert_eq!(enc(InsertionKind::ParamXml, "<a>&"), "&lt;a&gt;&amp;");
        assert_eq!(enc(InsertionKind::ParamXmlAttribute, "\"'"), "&quot;&apos;");
        // GraphQL `"` → `\"`, then JSON → `\\\"`.
        assert_eq!(enc(InsertionKind::GraphQl, "a\"b"), "a\\\\\\\"b");
    }
}

pub fn response<'a>(ctx: &'a CheckContext<'_>) -> Option<&'a Response> {
    ctx.exchange.response.as_ref()
}

pub fn is_html(resp: &Response) -> bool {
    resp.header("content-type")
        .map(|c| c.contains("html"))
        .unwrap_or(false)
}

pub fn html_document(resp: &Response) -> Option<Html> {
    if !is_html(resp) {
        return None;
    }
    Some(Html::parse_document(&String::from_utf8_lossy(resp.body())))
}

pub fn new_selector(s: &str) -> Selector {
    Selector::parse(s).expect("static selector must compile")
}

macro_rules! selectors {
    ($($name:ident => $expr:expr),* $(,)?) => {
        $(
            pub fn $name() -> Selector {
                static SEL: std::sync::OnceLock<Selector> = std::sync::OnceLock::new();
                SEL.get_or_init(|| new_selector($expr)).clone()
            }
        )*
    };
}

selectors! {
    scraper_input => "input",
    scraper_form => "form",
    scraper_link => "a[href]",
    scraper_script_src => "script[src]",
    scraper_stylesheet => "link[href]",
    scraper_iframe => "iframe[src]",
}
