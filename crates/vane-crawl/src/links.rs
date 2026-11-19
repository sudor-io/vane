//! HTML link extraction (spec-grade via html5ever/scraper).

use scraper::{Html, Selector};
use url::Url;
use vane_core::http::Response;

fn selector(expr: &str) -> Selector {
    Selector::parse(expr).expect("static selector must compile")
}

/// Extract same-navigable resources from an HTML document: anchors, form
/// actions, scripts, stylesheets, iframes. Absolute URLs resolved against
/// `base`. Non-HTTP schemes (mailto:, javascript:, tel:) are skipped.
pub fn extract(base: &Url, response: &Response) -> Vec<Url> {
    let body = String::from_utf8_lossy(response.body());
    let doc = Html::parse_document(&body);
    let mut out = Vec::new();

    let pairs: [(&str, &str); 6] = [
        ("a[href]", "href"),
        ("form[action]", "action"),
        ("script[src]", "src"),
        ("link[href]", "href"),
        ("iframe[src]", "src"),
        ("area[href]", "href"),
    ];
    for (expr, attr) in pairs {
        let sel = selector(expr);
        for element in doc.select(&sel) {
            if let Some(value) = element.value().attr(attr) {
                if let Ok(abs) = base.join(value) {
                    if matches!(abs.scheme(), "http" | "https") {
                        out.push(abs);
                    }
                }
            }
        }
    }
    out.sort_by_key(|u| u.to_string());
    out.dedup_by(|a, b| a.as_str() == b.as_str());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use vane_core::http::ResponseMeta;

    fn resp(body: &str) -> Response {
        Response::from_raw(
            Bytes::from(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}"
            )),
            ResponseMeta::unmeasured(),
        )
    }

    #[test]
    fn extracts_and_resolves_links() {
        let base: Url = "http://t.test/app/index.html".parse().unwrap();
        let r = resp(
            r##"<a href="/about">A</a><a href="sub.html">B</a>
            <script src="/static/app.js"></script>
            <form action="/search"><input name="q"></form>
            <a href="mailto:x@t.test">M</a><a href="#frag">F</a>"##,
        );
        let links = extract(&base, &r);
        let urls: Vec<&str> = links.iter().map(Url::as_str).collect();
        assert!(urls.contains(&"http://t.test/about"));
        assert!(urls.contains(&"http://t.test/app/sub.html"));
        assert!(urls.contains(&"http://t.test/static/app.js"));
        assert!(urls.contains(&"http://t.test/search"));
        assert!(!urls.iter().any(|u| u.starts_with("mailto:")));
    }
}
