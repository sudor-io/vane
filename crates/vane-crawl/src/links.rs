//! HTML link extraction (spec-grade via html5ever/scraper).

use std::sync::LazyLock;

use regex::Regex;
use scraper::{Html, Selector};
use url::Url;
use vane_core::http::{Request, Response};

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

    let pairs: [(&str, &str); 9] = [
        ("a[href]", "href"),
        ("script[src]", "src"),
        ("link[href]", "href"),
        ("iframe[src]", "src"),
        ("area[href]", "href"),
        ("frame[src]", "src"),
        ("embed[src]", "src"),
        ("object[data]", "data"),
        ("base[href]", "href"),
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
    // A form's action is a page only when the form itself uses GET; fetching
    // a POST action would trigger an endpoint nobody linked to.
    for form in doc.select(&selector("form[action]")) {
        let v = form.value();
        let is_get = |m: Option<&str>| m.is_none_or(|m| m.trim().eq_ignore_ascii_case("get"));
        if !is_get(v.attr("method")) {
            continue;
        }
        if let Some(abs) = v.attr("action").and_then(|a| base.join(a).ok()) {
            if matches!(abs.scheme(), "http" | "https") {
                out.push(abs);
            }
        }
    }
    out.sort_by_key(|u| u.to_string());
    out.dedup_by(|a, b| a.as_str() == b.as_str());
    out
}

/// A form submission discovered on a page, ready to send. With
/// `skip_destructive`, forms whose action or submit label names a destructive
/// action are left out.
pub fn forms(
    base: &Url,
    response: &Response,
    skip_destructive: bool,
) -> Vec<vane_core::http::Request> {
    forms_as(base, response, skip_destructive, Fill::default())
}

/// What is known about the values that forms expect.
#[derive(Debug, Clone, Copy, Default)]
pub struct Fill<'a> {
    /// The account's own password, so that submitting its settings does not
    /// change the login.
    pub password: Option<&'a str>,
    /// Values given by the user, by field name.
    pub values: Option<&'a std::collections::BTreeMap<String, String>>,
}

impl Fill<'_> {
    fn given(&self, name: &str) -> Option<&str> {
        self.values?
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Value for an empty field of type `ty`.
    pub fn value(&self, ty: &str, name: &str) -> String {
        self.given(name)
            .or(self.password.filter(|_| ty == "password"))
            .map_or_else(|| smart_value(ty, name), str::to_string)
    }
}

/// [`forms`], filled in with what is known.
pub fn forms_as(
    base: &Url,
    response: &Response,
    skip_destructive: bool,
    fill: Fill<'_>,
) -> Vec<vane_core::http::Request> {
    read_forms(base, response, skip_destructive, fill, &mut Vec::new())
}

/// Names of lists that change a setting instead of opening something.
static SETTING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)level|lang|locale|currency|theme|security|role|status|sort|order|country|state|city|month|day|year|zone|size|limit|qty|quantity|amount",
    )
    .expect("static regex")
});
const MENU_ENTRIES: std::ops::RangeInclusive<usize> = 5..=250;

/// [`forms_as`], also filling `menus` with one request for every entry of a
/// list that serves as a menu: a form with nothing to type in and a long
/// `<select>`, whose entries open different pages.
pub fn read_forms(
    base: &Url,
    response: &Response,
    skip_destructive: bool,
    fill: Fill<'_>,
    menus: &mut Vec<vane_core::http::Request>,
) -> Vec<vane_core::http::Request> {
    let body = String::from_utf8_lossy(response.body());
    let doc = Html::parse_document(&body);
    // Besides real forms: groups of fields a script submits.
    let form_sel = selector("form, [hx-post], [hx-get], [data-action]");
    let field_sel = selector("input, select, textarea, button");
    let option_sel = selector("option");
    let mut out = Vec::new();
    for form in doc.select(&form_sel) {
        let v = form.value();
        let address = |name: &str| {
            let a = v.attr(name).map(str::trim)?;
            (a.starts_with('/') || a.starts_with("http")).then_some(a)
        };
        let scripted = address("hx-post")
            .map(|a| (a, "post"))
            .or_else(|| address("hx-get").map(|a| (a, "get")))
            .or_else(|| {
                let a = address("data-action").filter(|_| v.name() != "form")?;
                Some((a, v.attr("data-method").unwrap_or("post")))
            });
        if scripted.is_none() && v.name() != "form" {
            continue;
        }
        let action = scripted
            .map(|(a, _)| a)
            .or(v.attr("action"))
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .and_then(|a| base.join(a).ok())
            .unwrap_or_else(|| base.clone());
        if !matches!(action.scheme(), "http" | "https") {
            continue;
        }
        let method = scripted
            .map(|(_, method)| method)
            .or(v.attr("method"))
            .unwrap_or("get")
            .trim()
            .to_ascii_uppercase();
        let multipart = v
            .attr("enctype")
            .is_some_and(|e| e.to_ascii_lowercase().contains("multipart"));
        let mut fields: Vec<(String, FieldValue)> = Vec::new();
        let mut radios_seen = std::collections::HashSet::new();
        let mut submit_done = false;
        if skip_destructive {
            let label = |el: scraper::ElementRef<'_>| {
                let text: String = el.text().collect();
                format!("{} {text}", el.value().attr("value").unwrap_or(""))
            };
            let destructive_button = form
                .select(&selector("button, input[type=submit], input[type=image]"))
                .any(|b| crate::looks_destructive(&label(b)));
            if destructive_button || crate::looks_destructive(action.path()) {
                continue;
            }
        }
        let mut entries: Option<(String, Vec<String>)> = None;
        let mut lists = 0;
        for el in form.select(&field_sel) {
            let ev = el.value();
            let Some(name) = ev.attr("name").filter(|n| !n.is_empty()) else {
                continue;
            };
            if ev.attr("disabled").is_some() {
                continue;
            }
            let tag = ev.name();
            let ty = ev
                .attr("type")
                .unwrap_or(if tag == "button" { "submit" } else { "text" });
            let ty = ty.to_ascii_lowercase();
            let current = ev.attr("value").map(str::to_string);
            let value = match (tag, ty.as_str()) {
                ("select", _) => {
                    let opts: Vec<_> = el.select(&option_sel).collect();
                    lists += 1;
                    if MENU_ENTRIES.contains(&opts.len()) && !SETTING.is_match(name) {
                        let values = opts
                            .iter()
                            .map(|o| (o.value().attr("value"), o.text().collect::<String>()))
                            .filter(|(_, text)| {
                                !(skip_destructive && crate::looks_destructive(text))
                            })
                            .map(|(value, text)| value.unwrap_or(text.trim()).to_string())
                            .filter(|value| !value.is_empty());
                        entries = Some((name.to_string(), values.collect()));
                    }
                    let chosen = opts
                        .iter()
                        .find(|o| o.value().attr("selected").is_some())
                        .or_else(|| {
                            opts.iter()
                                .find(|o| !o.value().attr("value").unwrap_or("x").is_empty())
                        })
                        .or(opts.first());
                    let val = chosen
                        .map(|o| {
                            o.value()
                                .attr("value")
                                .map(str::to_string)
                                .unwrap_or_else(|| o.text().collect::<String>().trim().to_string())
                        })
                        .unwrap_or_default();
                    FieldValue::Text(val)
                }
                ("textarea", _) => {
                    let t: String = el.text().collect();
                    FieldValue::Text(if t.trim().is_empty() { GUESS.into() } else { t })
                }
                (_, "submit" | "image") => {
                    if submit_done {
                        continue;
                    }
                    submit_done = true;
                    FieldValue::Text(current.unwrap_or_else(|| "Submit".into()))
                }
                (_, "reset" | "button") => continue,
                (_, "checkbox") => FieldValue::Text(current.unwrap_or_else(|| "on".into())),
                (_, "radio") => {
                    if !radios_seen.insert(name.to_string()) {
                        continue;
                    }
                    FieldValue::Text(current.unwrap_or_else(|| "on".into()))
                }
                (_, "file") => FieldValue::File,
                (_, "hidden") => FieldValue::Text(current.unwrap_or_default()),
                (_, t) => FieldValue::Text(match current.filter(|c| !c.is_empty()) {
                    Some(c) => c,
                    None => fill.value(t, name),
                }),
            };
            let value = match (value, fill.given(name)) {
                (FieldValue::Text(_), Some(given)) => FieldValue::Text(given.to_string()),
                (value, _) => value,
            };
            fields.push((name.to_string(), value));
        }
        if v.name() != "form" && fields.is_empty() {
            continue;
        }
        let typed = form.select(&field_sel).any(|el| is_typed_in(el.value()));
        if let Some((list, values)) = entries.filter(|_| lists == 1 && !typed) {
            for value in values {
                let chosen: Vec<_> = fields
                    .iter()
                    .map(|(name, old)| match *name == list {
                        true => (name.clone(), FieldValue::Text(value.clone())),
                        false => (name.clone(), old.clone()),
                    })
                    .collect();
                menus.extend(build_form_request(&action, &method, multipart, &chosen));
            }
        }
        if let Some(req) = build_form_request(&action, &method, multipart, &fields) {
            out.push(req);
        }
        // Scripts reading `data-action` mostly send JSON.
        if v.name() != "form" && method == "POST" && address("data-action").is_some() {
            out.push(json_form_request(&action, &fields));
        }
    }
    out
}

/// Whether a visitor enters something into this field.
fn is_typed_in(field: &scraper::node::Element) -> bool {
    let kind = field.attr("type").unwrap_or("text").to_ascii_lowercase();
    match field.name() {
        "textarea" => true,
        "input" => !matches!(
            kind.as_str(),
            "hidden" | "submit" | "image" | "button" | "reset"
        ),
        _ => false,
    }
}

#[derive(Debug, Clone)]
enum FieldValue {
    Text(String),
    File,
}

/// Plausible value for an empty input, by type then by name, so server-side
/// validation lets the request reach the code under test.
pub fn smart_value(ty: &str, name: &str) -> String {
    let n = name.to_ascii_lowercase();
    let v = match ty {
        "email" => "vane@example.com",
        "number" | "range" => "1",
        "tel" => "5555550100",
        "url" => "https://example.com/",
        "date" => "2024-01-15",
        "datetime-local" => "2024-01-15T10:00",
        "month" => "2024-01",
        "week" => "2024-W03",
        "time" => "10:00",
        "color" => "#336699",
        "password" => "VaneP4ss!word",
        _ if n.contains("mail") => "vane@example.com",
        _ if n.contains("phone") || n.contains("tel") || n.contains("mobile") => "5555550100",
        _ if n.contains("zip") || n.contains("postal") => "94105",
        _ if n.contains("url") || n.contains("website") || n.contains("homepage") => {
            "https://example.com/"
        }
        _ if n.contains("age")
            || n.contains("qty")
            || n.contains("quantity")
            || n.ends_with("id")
            || n.contains("count")
            || n.contains("amount")
            || n.contains("year") =>
        {
            "1"
        }
        _ if n.contains("date") => "2024-01-15",
        _ if n.contains("pass") => "VaneP4ss!word",
        _ if n.contains("user") || n.contains("login") => "vaneuser",
        _ if n.contains("name") => "Vane",
        _ if n.contains("city") => "Springfield",
        _ if n.contains("country") => "US",
        _ => GUESS,
    };
    v.to_string()
}

/// What [`smart_value`] enters where nothing tells what is expected.
const GUESS: &str = "vane";

/// `request` with numbers where a value was only guessed, or `None` if there
/// are none. Servers that convert their input refuse words for a number before
/// they run any code of the page.
pub fn with_numbers(request: &Request) -> Option<Request> {
    static IN_JSON: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!(r#"(:\s*)"{GUESS}""#)).expect("static regex"));
    static IN_PART: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(r#"(name="[^"]*"\r\n\r\n){GUESS}\r\n"#)).expect("static regex")
    });
    fn pairs(text: &str) -> String {
        let number = |pair: &str| match pair.split_once('=') {
            Some((name, GUESS)) => format!("{name}=1"),
            _ => pair.to_string(),
        };
        text.split('&').map(number).collect::<Vec<_>>().join("&")
    }

    let mut url = request.url.clone();
    if let Some(query) = request.url.query() {
        url.set_query(Some(&pairs(query)));
    }
    let raw = std::str::from_utf8(request.raw()).ok()?;
    let (head, body) = raw.split_once("\r\n\r\n")?;
    let kind = request
        .header("content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let new_body = if kind.contains("urlencoded") {
        pairs(body)
    } else if kind.contains("json") {
        IN_JSON.replace_all(body, "${1}\"1\"").into_owned()
    } else if kind.contains("multipart") {
        IN_PART.replace_all(body, "${1}1\r\n").into_owned()
    } else {
        body.to_string()
    };
    if url == request.url && new_body == body {
        return None;
    }
    let (first, headers) = head.split_once("\r\n")?;
    let mut parts = first.splitn(3, ' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    let target = match target.split_once('?') {
        Some((path, query)) => format!("{path}?{}", pairs(query)),
        None => target.to_string(),
    };
    let headers: Vec<String> = headers
        .split("\r\n")
        .map(|line| match line.split_once(':') {
            Some((name, _)) if name.eq_ignore_ascii_case("content-length") => {
                format!("{name}: {}", new_body.len())
            }
            _ => line.to_string(),
        })
        .collect();
    let raw = format!(
        "{method} {target} {version}\r\n{}\r\n\r\n{new_body}",
        headers.join("\r\n")
    );
    Some(Request::from_raw(url, raw.into()))
}

fn json_form_request(action: &Url, fields: &[(String, FieldValue)]) -> vane_core::http::Request {
    let body: serde_json::Map<String, serde_json::Value> = fields
        .iter()
        .filter_map(|(name, value)| match value {
            FieldValue::Text(t) => Some((name.clone(), t.clone().into())),
            FieldValue::File => None,
        })
        .collect();
    let body = serde_json::Value::Object(body).to_string();
    let target = &action[url::Position::BeforePath..url::Position::AfterQuery];
    let host = &action[url::Position::BeforeHost..url::Position::AfterPort];
    let raw = format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    vane_core::http::Request::from_raw(action.clone(), bytes::Bytes::from(raw))
}

fn build_form_request(
    action: &Url,
    method: &str,
    multipart: bool,
    fields: &[(String, FieldValue)],
) -> Option<vane_core::http::Request> {
    use bytes::Bytes;
    let text_pairs = || {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in fields {
            match v {
                FieldValue::Text(t) => {
                    ser.append_pair(k, t);
                }
                FieldValue::File => {
                    ser.append_pair(k, "vane.txt");
                }
            }
        }
        ser.finish()
    };
    let host = match action.port() {
        Some(p) => format!("{}:{p}", action.host_str()?),
        None => action.host_str()?.to_string(),
    };
    if method != "POST" {
        let mut url = action.clone();
        let q = text_pairs();
        url.set_query(if q.is_empty() { None } else { Some(&q) });
        url.set_fragment(None);
        return Some(vane_core::http::Request::get(url));
    }
    let target = match action.query() {
        Some(q) => format!("{}?{q}", action.path()),
        None => action.path().to_string(),
    };
    let (ct, body) = if multipart {
        let boundary = "----vaneFormBoundary7MA4YWxkTrZu0gW";
        let mut b = String::new();
        for (k, v) in fields {
            b.push_str(&format!("--{boundary}\r\n"));
            match v {
                FieldValue::Text(t) => {
                    b.push_str(&format!(
                        "Content-Disposition: form-data; name=\"{k}\"\r\n\r\n{t}\r\n"
                    ));
                }
                FieldValue::File => {
                    b.push_str(&format!(
                        "Content-Disposition: form-data; name=\"{k}\"; filename=\"vane.txt\"\r\nContent-Type: text/plain\r\n\r\nvane\r\n"
                    ));
                }
            }
        }
        b.push_str(&format!("--{boundary}--\r\n"));
        (format!("multipart/form-data; boundary={boundary}"), b)
    } else {
        (
            "application/x-www-form-urlencoded".to_string(),
            text_pairs(),
        )
    };
    let raw = format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    Some(vane_core::http::Request::from_raw(
        action.clone(),
        Bytes::from(raw),
    ))
}

/// Endpoint paths and same-site URLs referenced from JavaScript source:
/// string literals that look like routes (`"/api/v1/users"`,
/// `'https://app.example.com/x'`, `` `/orders/` ``). Template placeholders
/// and obvious non-routes (MIME types, regex fragments) are rejected.
pub fn js_endpoints(base: &Url, source: &str) -> Vec<Url> {
    let b = source.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() && out.len() < 300 {
        let q = b[i];
        if q == b'"' || q == b'\'' || q == b'`' {
            let start = i + 1;
            let mut j = start;
            while j < b.len() && b[j] != q && b[j] != b'\n' && j - start < 512 {
                if b[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            if j < b.len() && b[j] == q {
                let lit = &source[start..j];
                if let Some(u) = route_literal(base, lit) {
                    out.push(u);
                }
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out.sort_by_key(|u| u.to_string());
    out.dedup_by(|a, b| a.as_str() == b.as_str());
    out
}

fn route_literal(base: &Url, lit: &str) -> Option<Url> {
    if lit.len() < 2 || lit.len() > 300 || lit.contains("${") || lit.contains(' ') {
        return None;
    }
    let ok_chars = lit
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"/-._~?=&%:+,;@#".contains(&c));
    if !ok_chars {
        return None;
    }
    let is_abs = lit.starts_with("http://") || lit.starts_with("https://");
    let is_root = lit.starts_with('/') && !lit.starts_with("//") && lit.len() > 1;
    if !(is_abs || is_root) {
        return None;
    }
    // Pieces of minified code between two slashes, not paths.
    if lit.split('?').next().is_some_and(|path| path.contains(',')) {
        return None;
    }
    // Needs at least one alphabetic path segment (rejects "/", "/*/", "//").
    if !lit.bytes().any(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let u = base.join(lit).ok()?;
    matches!(u.scheme(), "http" | "https").then_some(u)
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
    fn a_logged_in_user_keeps_the_password() {
        let base: Url = "http://t.test/".parse().unwrap();
        let r = resp(
            r#"<form action="/me" method="post"><input name="mail" type="email">
            <input name="new" type="password"><input name="again" type="password"></form>"#,
        );
        let body = |forms: Vec<vane_core::http::Request>| {
            String::from_utf8_lossy(forms[0].body()).into_owned()
        };
        let own = Fill {
            password: Some("s3cret"),
            values: None,
        };
        assert_eq!(
            body(forms_as(&base, &r, true, own)),
            "mail=vane%40example.com&new=s3cret&again=s3cret"
        );
        let given = [("MAIL".to_string(), "jo@t.test".to_string())].into();
        let own = Fill {
            values: Some(&given),
            ..own
        };
        assert!(body(forms_as(&base, &r, true, own)).starts_with("mail=jo%40t.test&new=s3cret"));
        assert!(!body(forms(&base, &r, true)).contains("s3cret"));
    }

    #[test]
    fn only_long_lists_without_text_fields_are_menus() {
        let base: Url = "http://t.test/".parse().unwrap();
        let options: String = (0..6)
            .map(|n| format!("<option value={n}>n{n}</option>"))
            .collect();
        let menus = |fields: &str| {
            let r = resp(&format!("<form method=post action=/go>{fields}</form>"));
            let mut menus = Vec::new();
            read_forms(&base, &r, true, Fill::default(), &mut menus);
            menus
        };
        let list = |name: &str| format!("<select name={name}>{options}</select>");
        let found = menus(&list("bug"));
        assert_eq!(found.len(), 6);
        assert!(found[5].body().ends_with(b"bug=5"));
        assert!(menus(&list("security_level")).is_empty(), "a setting");
        assert!(
            menus(&(list("bug") + "<input name=q>")).is_empty(),
            "a search"
        );
        assert!(menus("<select name=bug><option>1<option>2</select>").is_empty());
        let risky = menus(&list("bug").replace(">n5<", ">Delete all<"));
        assert_eq!(risky.len(), 5, "destructive entries are left out");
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

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use bytes::Bytes;
    use vane_core::http::ResponseMeta;

    fn html(body: &str) -> Response {
        Response::from_raw(
            Bytes::from(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}"
            )),
            ResponseMeta::unmeasured(),
        )
    }

    #[test]
    fn forms_are_submitted_with_typed_values() {
        let base: Url = "http://t.test/contact".parse().unwrap();
        let resp = html(
            r#"<form method="post" action="/send">
                 <input type="hidden" name="csrf" value="tok">
                 <input type="email" name="from">
                 <input name="age">
                 <select name="topic"><option value="">--</option><option value="sales">Sales</option></select>
                 <textarea name="msg"></textarea>
                 <input type="submit" name="go" value="Send">
                 <input type="submit" name="other" value="Other">
               </form>
               <form action="/search"><input name="q"></form>"#,
        );
        let reqs = forms(&base, &resp, true);
        assert_eq!(reqs.len(), 2);
        let post = String::from_utf8_lossy(reqs[0].raw()).to_string();
        assert!(post.starts_with("POST /send HTTP/1.1"), "{post}");
        assert!(
            post.ends_with("csrf=tok&from=vane%40example.com&age=1&topic=sales&msg=vane&go=Send"),
            "{post}"
        );
        assert_eq!(reqs[1].url.as_str(), "http://t.test/search?q=vane");
    }

    #[test]
    fn guessed_words_become_numbers() {
        let base: Url = "http://t.test/".parse().unwrap();
        let page = html(
            "<form method=post action=/a><input name=stars><input name=mail><input name=k value='a vane'></form>\
             <form action=/b><input name=stars></form>\
             <form method=post action=/c enctype=multipart/form-data><input name=stars><input type=file name=f></form>\
             <form method=post action=/d><input name=n type=number></form>",
        );
        let sent = forms(&base, &page, true);
        let first = with_numbers(&sent[0]).unwrap();
        assert_eq!(first.body(), b"stars=1&mail=vane%40example.com&k=a+vane");
        assert_eq!(first.header("content-length"), Some("40"));
        let second = with_numbers(&sent[1]).unwrap();
        assert_eq!(second.url.as_str(), "http://t.test/b?stars=1");
        assert!(second.raw().starts_with(b"GET /b?stars=1 HTTP/1.1\r\n"));
        let third = with_numbers(&sent[2]).unwrap();
        let body = String::from_utf8_lossy(third.body()).into_owned();
        assert!(body.contains("name=\"stars\"\r\n\r\n1\r\n"), "{body}");
        assert!(body.contains("text/plain\r\n\r\nvane\r\n"), "{body}");
        assert_eq!(with_numbers(&sent[3]), None);

        let raw = "POST /j HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/json\r\nContent-Length: 26\r\n\r\n{\"a\": \"vane\",\"b\":\"vanes\"}";
        let request = Request::from_raw("http://t.test/j".parse().unwrap(), raw.into());
        let sent = with_numbers(&request).unwrap();
        assert_eq!(sent.body(), br#"{"a": "1","b":"vanes"}"#);
    }

    #[test]
    fn multipart_forms_carry_a_file_part() {
        let base: Url = "http://t.test/".parse().unwrap();
        let resp = html(
            r#"<form method="post" enctype="multipart/form-data" action="/up"><input type="file" name="doc"><input name="title"></form>"#,
        );
        let reqs = forms(&base, &resp, true);
        let raw = String::from_utf8_lossy(reqs[0].raw()).to_string();
        assert!(raw.contains("Content-Type: multipart/form-data; boundary="));
        assert!(raw.contains("filename=\"vane.txt\""));
        assert!(raw.contains("name=\"title\"\r\n\r\nvane\r\n"));
    }

    #[test]
    fn js_routes_are_extracted() {
        let base: Url = "http://t.test/static/app.js".parse().unwrap();
        let js = r#"fetch("/api/v1/users?active=1"); const u = '/orders/' + id; var re = /a\/b/; x="text/html"; y=`/x/${id}`; z="//cdn.example.com/a.js"; w = "http://t.test/admin/panel";"#;
        let got: Vec<String> = js_endpoints(&base, js)
            .iter()
            .map(|u| u.to_string())
            .collect();
        assert_eq!(
            got,
            vec![
                "http://t.test/admin/panel",
                "http://t.test/api/v1/users?active=1",
                "http://t.test/orders/",
            ]
        );
    }

    #[test]
    fn destructive_forms_and_post_actions_are_not_touched() {
        let base: Url = "http://t.test/account".parse().unwrap();
        let resp = html(
            r#"<form method="post" action="/account/x"><button name="go">Delete account</button></form>
               <form method="post" action="/users/remove"><input name="id"></form>
               <form method="post" action="/profile"><input name="bio"></form>
               <form action="/search"><input name="q"></form>"#,
        );
        let urls: Vec<String> = forms(&base, &resp, true)
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(urls, ["/profile", "/search"]);
        assert_eq!(forms(&base, &resp, false).len(), 4, "opt-out submits all");
        let links: Vec<String> = extract(&base, &resp)
            .iter()
            .map(|u| u.path().to_string())
            .collect();
        assert_eq!(links, ["/search"], "POST actions are not fetched as pages");
    }

    #[test]
    fn field_groups_submitted_by_scripts() {
        let base: Url = "http://t.test/p".parse().unwrap();
        let page = r##"HTTP/1.1 200 OK
Content-Type: text/html

<div data-method="post" data-action="/subscribe"><input type=email name=email></div>
<div hx-get="/find"><input name=q></div>
<div data-action="click->menu#open"><input name=x></div>
<a hx-post="/like">no fields</a>
<form hx-post="/save" action="/old"><input name=n value=1></form>"##;
        let response = Response::from_raw(
            bytes::Bytes::from(
                page.replacen("\n\n", "\r\n\r\n", 1)
                    .replacen("OK\n", "OK\r\n", 1),
            ),
            vane_core::http::ResponseMeta::unmeasured(),
        );
        let got: Vec<String> = forms(&base, &response, true)
            .iter()
            .map(|r| {
                let raw = String::from_utf8_lossy(r.raw()).into_owned();
                let line = raw.split(" HTTP").next().unwrap_or("").to_string();
                format!("{line} {}", String::from_utf8_lossy(r.body()))
            })
            .collect();
        assert_eq!(
            got,
            [
                "POST /subscribe email=vane%40example.com",
                "POST /subscribe {\"email\":\"vane@example.com\"}",
                "GET /find?q=vane ",
                "POST /save n=1",
            ]
        );
    }
}
