//! Shared helpers for checks.

use scraper::{Html, Selector};
use vane_core::check::CheckContext;
use vane_core::http::Response;
use vane_core::{InsertionKind, InsertionPoint};

/// Encode an injected value for the insertion point's syntax. JSON string
/// ranges include their quotes in the range, so payloads there are re-quoted
/// and escaped; every other kind splices raw bytes.
pub fn encode_splice(ip: &InsertionPoint, value: &str) -> Vec<u8> {
    match ip.kind {
        InsertionKind::ParamJson => {
            let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
            format!("\"{escaped}\"").into_bytes()
        }
        _ => value.as_bytes().to_vec(),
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
