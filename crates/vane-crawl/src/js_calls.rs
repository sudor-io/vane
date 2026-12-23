//! API requests reconstructed from JavaScript source.
//!
//! Single-page applications build their API calls from pieces:
//!
//! ```js
//! host = this.server + `/rest/products`;
//! search(t) { return this.http.get(`${this.host}/search?q=${t}`) }
//! login(e) { return this.http.post(this.server + "/rest/login", e) }
//! ```
//!
//! This module finds HTTP client calls, evaluates the address expression
//! (string and template literals, concatenation, variables assigned nearby),
//! and collects query parameters and body fields from object literals, or, for
//! a body passed in as an argument, from the places that call the function. It
//! is a tolerant scanner for minified code, not a JavaScript interpreter:
//! whatever it cannot resolve is replaced with a plausible value or skipped.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use url::Url;
use vane_core::http::Request;

use crate::links::smart_value;

const MAX_CALLS: usize = 400;
/// How far from a call its argument's fields are looked for.
const NEARBY: usize = 4_000;

#[derive(Debug, Clone, PartialEq)]
enum Piece {
    Text(String),
    /// A value not known statically, with the name it goes by.
    Unknown(String),
}

/// One reconstructed call.
#[derive(Debug, Clone, PartialEq)]
pub struct ApiCall {
    pub method: String,
    pub url: Url,
    /// Body field names; empty when there is no JSON body.
    pub fields: Vec<String>,
    /// A body written out in the source, such as an XML document.
    pub document: Option<String>,
}

impl ApiCall {
    pub fn into_request(self) -> Request {
        if let Some(document) = &self.document {
            let is_xml = document.trim_start().starts_with('<');
            let content_type = if is_xml {
                "application/xml"
            } else {
                "text/plain"
            };
            return self.with_body(content_type, document);
        }
        if self.fields.is_empty() {
            return match self.method.as_str() {
                "GET" => Request::get(self.url),
                _ => self.with_body("application/json", ""),
            };
        }
        let body: serde_json::Map<String, serde_json::Value> = self
            .fields
            .iter()
            .map(|name| {
                let value = smart_value("text", name);
                let value = match value.parse::<i64>() {
                    Ok(n) => n.into(),
                    Err(_) => value.into(),
                };
                (name.clone(), value)
            })
            .collect();
        self.with_body(
            "application/json",
            &serde_json::Value::Object(body).to_string(),
        )
    }

    fn with_body(&self, content_type: &str, body: &str) -> Request {
        let target = &self.url[url::Position::BeforePath..url::Position::AfterQuery];
        let host = &self.url[url::Position::BeforeHost..url::Position::AfterPort];
        let raw = format!(
            "{} {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            self.method,
            body.len()
        );
        Request::from_raw(self.url.clone(), Bytes::from(raw))
    }
}

fn call_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:\.(get|post|put|patch|delete|getJSON|ajax|open)|\b(fetch|axios))(?:<[^<>()]{0,60}>)?\(",
        )
        .expect("static regex")
    })
}

/// Any function called with an options object that has a `url`: in bundles the
/// client's own name is gone (`De({url:…,method:"post",data:e})`).
fn options_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\w$]\(\{(?:[^{}]{0,200},)?\s*url\s*:").expect("static regex"))
}

fn assignment_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"([A-Za-z_$][\w$]*)\s*[=:]\s*(?:[\w$.]+\s*\+\s*)?[`'"]"#)
            .expect("static regex")
    })
}

fn method_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"([A-Za-z_$][\w$]*)\s*(?:[=:]\s*(?:async\s*)?(?:function\s*)?)?\(([\w$,\s]*)\)\s*(?:=>\s*)?\{",
        )
        .expect("static regex")
    })
}

/// Paths (and same-named variables) assigned in the source, by position.
type Assignments = HashMap<String, Vec<(usize, String)>>;

/// API calls in `source`, resolved against the site of `base`.
pub fn api_calls(base: &Url, source: &str) -> Vec<ApiCall> {
    let assigned = path_assignments(source);
    let mut calls: BTreeMap<(String, String), ApiCall> = BTreeMap::new();
    let named = call_pattern().captures_iter(source).map(|found| {
        let name = found.get(1).or(found.get(2)).map_or("", |m| m.as_str());
        (name, found.get(0).map_or(0, |m| m.end()))
    });
    let by_options = options_pattern()
        .find_iter(source)
        .map(|found| ("ajax", found.start() + 2));
    for (name, start) in named.chain(by_options) {
        if calls.len() >= MAX_CALLS {
            break;
        }
        if let Some(call) = read_call(base, source, &assigned, name, start) {
            let key = (call.method.clone(), call.url.to_string());
            let known = calls.entry(key).or_insert_with(|| call.clone());
            if known.fields.len() < call.fields.len() {
                *known = call;
            }
        }
    }
    calls.into_values().collect()
}

fn read_call(
    base: &Url,
    source: &str,
    assigned: &Assignments,
    name: &str,
    start: usize,
) -> Option<ApiCall> {
    let args = arguments(source, start);
    let (at, first) = *args.first()?;
    let options = |slice: (usize, &str)| object_entries(slice.1);
    let eval = |at: usize, text: &str| resolve(&expression(text)?, assigned, at);

    let (method, address, params, body) = match name {
        "ajax" | "axios" if first.starts_with('{') => {
            let o = options((at, first));
            let text = |k: &str| o.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
            let method = text("method").or(text("type")).unwrap_or("GET");
            (
                literal(method).unwrap_or_else(|| "GET".into()),
                eval(at, text("url")?)?,
                text("params").map(str::to_string),
                text("data").map(str::to_string),
            )
        }
        "fetch" | "axios" | "ajax" => {
            let o = args.get(1).map(|a| options(*a)).unwrap_or_default();
            let text = |k: &str| o.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
            let method = text("method").and_then(|m| literal(&m));
            (
                method.unwrap_or_else(|| "GET".into()),
                eval(at, first)?,
                text("params"),
                text("body").or(text("data")),
            )
        }
        // XMLHttpRequest: open("POST", url). The body is sent elsewhere.
        "open" => {
            let (at, second) = *args.get(1)?;
            (literal(first)?, eval(at, second)?, None, None)
        }
        "get" | "getJSON" | "delete" => {
            let second = args.get(1).map(|a| a.1.to_string());
            let params = second.as_ref().and_then(|text| {
                let o = object_entries(text);
                match o.iter().find(|(n, _)| n == "params") {
                    Some((_, v)) => Some(v.clone()),
                    None if name == "getJSON" => Some(text.clone()),
                    None => None,
                }
            });
            let method = if name == "delete" { "DELETE" } else { "GET" };
            (method.to_string(), eval(at, first)?, params, None)
        }
        _ => {
            let body = args.get(1).map(|a| a.1.to_string());
            (name.to_string(), eval(at, first)?, None, body)
        }
    };
    let method = method.trim().to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return None;
    }
    let mut url = render(base, &address)?;
    if let Some(params) = params {
        for name in fields_of(source, &params, start) {
            if !url.query_pairs().any(|(k, _)| k == name.as_str()) {
                let value = smart_value("text", &name);
                url.query_pairs_mut().append_pair(&name, &value);
            }
        }
    }
    let mut fields = Vec::new();
    let mut document = None;
    if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        if let Some(body) = body {
            fields = fields_of(source, &body, start);
            document = literal(&body)
                .map(|text| {
                    text.replace("\\n", "\n")
                        .replace("\\\"", "\"")
                        .replace("\\'", "'")
                })
                .filter(|text| !text.trim().is_empty());
        }
        if fields.is_empty() && document.is_none() {
            fields = conventional_fields(url.path());
        }
        // Nothing to send and nothing in the address: nothing to test.
        if fields.is_empty() && document.is_none() && url.query().is_none() {
            return None;
        }
    }
    Some(ApiCall {
        method,
        url,
        fields,
        document,
    })
}

/// Fields of a request whose body could not be traced. Only sign-in endpoints
/// are conventional enough to guess.
fn conventional_fields(path: &str) -> Vec<String> {
    let path = path.to_ascii_lowercase();
    let sign_in = [
        "login",
        "signin",
        "sign-in",
        "authenticate",
        "/auth",
        "/token",
        "/session",
    ];
    if sign_in.iter().any(|w| path.contains(w)) {
        return ["email", "username", "password"].map(String::from).to_vec();
    }
    Vec::new()
}

// ------------------------------------------------------------- expressions

fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// End of the quoted string (or template) starting at `i`, past its quote.
fn string_end(s: &[u8], i: usize) -> Option<usize> {
    let quote = s[i];
    let mut j = i + 1;
    while j < s.len() {
        match s[j] {
            b'\\' => j += 1,
            b'$' if quote == b'`' && s.get(j + 1) == Some(&b'{') => {
                j = group_end(s, j + 1)?;
                continue;
            }
            b'\n' if quote != b'`' => return None,
            c if c == quote => return Some(j + 1),
            _ => {}
        }
        j += 1;
    }
    None
}

/// End of the bracketed group starting at `i`, past its closing bracket.
fn group_end(s: &[u8], i: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = i;
    while j < s.len() && j - i < 20_000 {
        match s[j] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j + 1);
                }
            }
            b'"' | b'\'' | b'`' => {
                j = string_end(s, j)?;
                continue;
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// Split `s[start..]` at top-level commas until the enclosing group closes.
/// Returns each part's position and trimmed text.
fn arguments(source: &str, start: usize) -> Vec<(usize, &str)> {
    let s = source.as_bytes();
    let mut out = Vec::new();
    let (mut from, mut j) = (start, start);
    loop {
        let closed = j >= s.len() || matches!(s[j], b')' | b']' | b'}');
        if closed || s[j] == b',' {
            let text = source.get(from..j).unwrap_or("").trim();
            if !text.is_empty() {
                out.push((from, text));
            }
            if closed || out.len() >= 40 {
                return out;
            }
            from = j + 1;
        } else if matches!(s[j], b'(' | b'[' | b'{') {
            match group_end(s, j) {
                Some(end) => j = end,
                None => return out,
            }
            continue;
        } else if matches!(s[j], b'"' | b'\'' | b'`') {
            match string_end(s, j) {
                Some(end) => j = end,
                None => return out,
            }
            continue;
        }
        j += 1;
    }
}

/// Top-level `key: value` pairs of an object literal (shorthand `{a, b}` maps
/// a name to itself; spreads and methods are ignored).
fn object_entries(text: &str) -> Vec<(String, String)> {
    let Some(inner) = text.trim().strip_prefix('{') else {
        return Vec::new();
    };
    arguments(inner, 0)
        .into_iter()
        .filter_map(|(_, entry)| {
            let (key, value) = match entry.split_once(':') {
                Some((k, v)) => (k.trim(), v.trim()),
                None => (entry, entry),
            };
            let key = key.trim_matches(['"', '\'']);
            let valid = !key.is_empty()
                && key.len() <= 60
                && key.bytes().all(|b| is_name(b) || b == b'-' || b == b'.');
            valid.then(|| (key.to_string(), value.to_string()))
        })
        .collect()
}

fn literal(text: &str) -> Option<String> {
    match expression(text)?.as_slice() {
        [Piece::Text(t)] => Some(t.clone()),
        _ => None,
    }
}

/// Parse a concatenation of literals and names. `None` for anything else.
fn expression(text: &str) -> Option<Vec<Piece>> {
    let s = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        while s.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        match *s.get(i)? {
            b'"' | b'\'' => {
                let end = string_end(s, i)?;
                out.push(Piece::Text(text.get(i + 1..end - 1)?.replace("\\/", "/")));
                i = end;
            }
            b'`' => {
                let end = string_end(s, i)?;
                let body = text.get(i + 1..end - 1)?;
                let mut rest = body;
                while let Some(at) = rest.find("${") {
                    out.push(Piece::Text(rest[..at].to_string()));
                    let close = group_end(rest.as_bytes(), at + 1)?;
                    let inner = expression(&rest[at + 2..close - 1]);
                    out.extend(inner.unwrap_or_else(|| vec![Piece::Unknown(String::new())]));
                    rest = &rest[close..];
                }
                out.push(Piece::Text(rest.to_string()));
                i = end;
            }
            c if is_name(c) || c == b'(' => {
                let from = i;
                let mut last = i;
                while let Some(&c) = s.get(i) {
                    if is_name(c) {
                        i += 1;
                    } else if c == b'.' || (c == b'?' && s.get(i + 1) == Some(&b'.')) {
                        i += 1;
                        last = i;
                    } else if c == b'(' || c == b'[' {
                        i = group_end(s, i)?;
                    } else {
                        break;
                    }
                }
                let name: String = text
                    .get(last.max(from)..i)?
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
                    .collect();
                out.push(Piece::Unknown(name));
            }
            _ => return None,
        }
        while s.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        match s.get(i) {
            Some(b'+') => i += 1,
            _ => return Some(out),
        }
    }
}

/// Variables holding a path, such as `host = this.server + "/api/users"`.
fn path_assignments(source: &str) -> Assignments {
    let mut out = Assignments::new();
    for found in assignment_pattern().captures_iter(source) {
        let (Some(whole), Some(name)) = (found.get(0), found.get(1)) else {
            continue;
        };
        let value_at = name.end() + 1;
        let Some(end) = source[value_at..]
            .char_indices()
            .map(|(i, _)| value_at + i)
            .take_while(|i| i - value_at <= 400)
            .last()
        else {
            continue;
        };
        let text = source[value_at..end].trim_start_matches([' ', '=', ':', '\n', '\t']);
        let Some(pieces) = expression(text) else {
            continue;
        };
        // Leading unknown parts are the server's origin.
        let value: String = pieces
            .iter()
            .skip_while(|p| matches!(p, Piece::Unknown(_)))
            .map_while(|p| match p {
                Piece::Text(t) => Some(t.as_str()),
                Piece::Unknown(_) => None,
            })
            .collect();
        let is_path = (value.starts_with('/') && !value.starts_with("//") && value.len() > 1)
            || value.starts_with("http://")
            || value.starts_with("https://");
        if is_path && !value.contains([' ', '<', '\n']) {
            out.entry(name.as_str().to_string())
                .or_default()
                .push((whole.start(), value));
        }
    }
    out
}

/// Replace names by the value assigned to them closest before `at`.
fn resolve(pieces: &[Piece], assigned: &Assignments, at: usize) -> Option<Vec<Piece>> {
    Some(
        pieces
            .iter()
            .map(|piece| match piece {
                Piece::Unknown(name) => assigned
                    .get(name)
                    .and_then(|values| {
                        let before = values.partition_point(|(pos, _)| *pos < at);
                        values.get(before.saturating_sub(1))
                    })
                    // Short names are reused all over minified code; only a
                    // nearby assignment can be the same variable.
                    .filter(|(pos, _)| name.len() > 2 || at.abs_diff(*pos) < NEARBY)
                    .map_or_else(|| piece.clone(), |(_, v)| Piece::Text(v.clone())),
                Piece::Text(_) => piece.clone(),
            })
            .collect(),
    )
}

/// Turn a resolved address into a URL on the site of `base`.
fn render(base: &Url, pieces: &[Piece]) -> Option<Url> {
    let mut out = String::new();
    for piece in pieces {
        match piece {
            Piece::Text(t) => out.push_str(t),
            // The origin, or nothing to attach a value to.
            Piece::Unknown(_) if out.is_empty() => {}
            Piece::Unknown(name) => match out.rsplit_once('?') {
                Some((_, query)) => {
                    let last = query.rsplit('&').next().unwrap_or("");
                    if let Some((param, "")) = last.split_once('=') {
                        let value = smart_value("text", param);
                        out.extend(url::form_urlencoded::byte_serialize(value.as_bytes()));
                    }
                }
                None if out.ends_with('/') => {
                    out.push_str(if name.to_ascii_lowercase().contains("name") {
                        "vane"
                    } else {
                        "1"
                    });
                }
                None => {}
            },
        }
    }
    let path = out.split(['?', '#']).next().unwrap_or("");
    let absolute = out.starts_with("http://") || out.starts_with("https://");
    let plausible = path.bytes().any(|b| b.is_ascii_alphabetic())
        && !out.starts_with("//")
        && out.len() <= 300
        && out
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~?=&%:+,;@#!$*".contains(&b));
    if !plausible {
        return None;
    }
    // `fetch("api/users")` resolves against the page, not the script file.
    let mut url = if absolute || out.starts_with('/') {
        base.join(&out).ok()?
    } else if out.contains('/') {
        base.join(&format!("/{}", out.trim_start_matches("./")))
            .ok()?
    } else {
        return None;
    };
    url.set_fragment(None);
    Some(url)
}

// ------------------------------------------------------------- body fields

/// Field names of the value `text` passed at `at`: an object literal, a
/// serialised one, or a variable traced to where it is filled in.
fn fields_of(source: &str, text: &str, at: usize) -> Vec<String> {
    let mut text = text.trim();
    for wrapper in ["JSON.stringify(", "new URLSearchParams("] {
        if let Some(inner) = text.strip_prefix(wrapper) {
            text = inner.trim_end_matches(')').trim();
        }
    }
    if text.starts_with('{') {
        return names(object_entries(text));
    }
    let variable = text.rsplit('.').next().unwrap_or("");
    if variable.is_empty() || !variable.bytes().all(is_name) {
        return Vec::new();
    }
    if text.contains('.') {
        return assigned_fields(source, variable, at);
    }
    // A plain name: a local object, or a parameter of the enclosing function
    // whose value comes from that function's callers.
    let near = window(source, at.saturating_sub(600), at);
    let enclosing = method_pattern().captures_iter(near).last();
    let parameter = enclosing.and_then(|c| {
        let index = c[2].split(',').position(|p| p.trim() == variable)?;
        Some((c[1].to_string(), index))
    });
    let Some((function, index)) = parameter else {
        return assigned_fields(source, variable, at);
    };
    if function.len() < 3 {
        return Vec::new();
    }
    let needle = format!(".{function}(");
    let mut found: Vec<String> = Vec::new();
    for (call, _) in source.match_indices(&needle).take(20) {
        let start = call + needle.len();
        let Some((at, arg)) = arguments(source, start).get(index).copied() else {
            continue;
        };
        let fields = if arg.starts_with('{') {
            names(object_entries(arg))
        } else {
            let variable = arg.rsplit('.').next().unwrap_or("");
            if variable.is_empty() || !variable.bytes().all(is_name) {
                continue;
            }
            assigned_fields(source, variable, at)
        };
        for field in fields {
            if !found.contains(&field) && found.len() < 30 {
                found.push(field);
            }
        }
    }
    found
}

fn names(entries: Vec<(String, String)>) -> Vec<String> {
    entries.into_iter().map(|(name, _)| name).collect()
}

/// `variable.field = …` and `variable = { field: … }` near `at`.
fn assigned_fields(source: &str, variable: &str, at: usize) -> Vec<String> {
    let text = window(source, at.saturating_sub(NEARBY), at + 200);
    let bytes = text.as_bytes();
    let mut out: Vec<String> = Vec::new();
    for (i, _) in text.match_indices(variable) {
        if i > 0 && is_name(bytes[i - 1]) {
            continue;
        }
        let rest = &text[i + variable.len()..];
        let found = if let Some(field) = rest.strip_prefix('.') {
            let name: String = field
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let after = field[name.len()..].trim_start();
            let assigned = after.starts_with('=') && !after.starts_with("==");
            if assigned && !name.is_empty() {
                vec![name]
            } else {
                Vec::new()
            }
        } else if let Some(value) = rest.trim_start().strip_prefix('=') {
            names(object_entries(value))
        } else {
            Vec::new()
        };
        for name in found {
            if !out.contains(&name) && out.len() < 30 {
                out.push(name);
            }
        }
    }
    out
}

/// `source[from..to]`, widened to character boundaries.
fn window(source: &str, from: usize, to: usize) -> &str {
    let mut from = from.min(source.len());
    let mut to = to.min(source.len());
    while !source.is_char_boundary(from) {
        from -= 1;
    }
    while !source.is_char_boundary(to) {
        to += 1;
    }
    &source[from..to]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(source: &str) -> Vec<String> {
        let base: Url = "http://t.test/static/app.js".parse().unwrap();
        api_calls(&base, source)
            .into_iter()
            .map(|c| {
                let url = c
                    .url
                    .as_str()
                    .strip_prefix("http://t.test")
                    .map(str::to_string);
                let url = url.unwrap_or_else(|| c.url.to_string());
                match c.fields.is_empty() {
                    true => format!("{} {url}", c.method),
                    false => format!("{} {url} {{{}}}", c.method, c.fields.join(",")),
                }
            })
            .collect()
    }

    #[test]
    fn service_classes_with_shared_property_names() {
        let source = r#"var A=(()=>{class e{http=x(D);hostServer=L.hostServer;host=this.hostServer+`/api/Products`;search(t){return this.http.get(`${this.hostServer}/rest/products/search?q=${t}`).pipe(m(i=>i.data))}find(t){return this.http.get(this.host+`/`,{params:t})}get(t){return this.http.get(`${this.host}/${t}?d=${encodeURIComponent(new Date().toDateString())}`)}}})();
        var B=(()=>{class e{host=this.hostServer+`/rest/reviews`;like(e){return this.http.post(this.host+`/like`,{id:e,rating:5})}}})();"#;
        assert_eq!(
            found(source),
            [
                "GET /api/Products/",
                "GET /api/Products/1?d=vane",
                "GET /rest/products/search?q=vane",
                "POST /rest/reviews/like {id,rating}",
            ]
        );
    }

    #[test]
    fn body_fields_are_traced_to_the_callers() {
        let source = r#"class S{login(e){return this.isOn.next(!0),this.http.post(this.server+`/rest/user/login`,e)}save(e){return this.http.post("/api/Feedbacks",e)}reset(e){return this.http.post("/api/reset",e)}}
        class C{go(){this.user={},this.user.email=this.mail.value,this.user.password=this.pass.value,this.svc.login(this.user).subscribe()}
        send(){this.svc.save({comment:this.c,rating:this.r})}}"#;
        assert_eq!(
            found(source),
            [
                "POST /api/Feedbacks {comment,rating}",
                "POST /rest/user/login {email,password}",
            ],
            "a body that cannot be traced is not invented"
        );
        // Sign-in endpoints are the exception.
        assert_eq!(
            found("login(q){return h.post('/api/login',q)}"),
            ["POST /api/login {email,username,password}"]
        );
    }

    #[test]
    fn other_clients() {
        assert_eq!(
            found(
                r#"fetch("/api/a?x="+v,{method:"POST",headers:{},body:JSON.stringify({name:n,qty:1})})"#
            ),
            ["POST /api/a?x=vane {name,qty}"]
        );
        assert_eq!(
            found(r#"$.ajax({url:'/api/b/'+id,type:'GET',data:{}});$.getJSON("/api/c",{page:p})"#),
            ["GET /api/b/1", "GET /api/c?page=1"]
        );
        assert_eq!(
            found(r#"axios.get("api/d",{params:{sort:s}})"#),
            ["GET /api/d?sort=vane"]
        );
        assert_eq!(found(r#"r.open("GET","/api/e",true)"#), ["GET /api/e"]);
        assert_eq!(
            found(r#"m.get("key");s.delete(id);map.get(`a b`)"#),
            [""; 0]
        );
    }

    #[test]
    fn unnamed_clients_taking_an_options_object() {
        let source = r#"(e=>{e.Users="/api/users",e.Subs="/api/subs",e.Meta="/api/meta"})(we);
        function a(e){return De({url:`${we.Users}/one/${e}`,method:"get"})}
        function b(e){return De({url:`${we.Subs}?email=${e}`,method:"post"})}
        function c(){return De({url:`${we.Meta}`,method:"post",headers:{"content-type":"text/xml"},data:'<?xml version="1.0"?><a>1</a>'})}
        function d(){return De({headers:h,url:we.Users,method:"post",data:{name:n}})}
        x({url:e,body:t});y({url:!0})"#;
        assert_eq!(
            found(source),
            [
                "GET /api/users/one/1",
                "POST /api/meta",
                "POST /api/subs?email=vane%40example.com",
                "POST /api/users {name}",
            ]
        );
        let base: Url = "http://t.test/app.js".parse().unwrap();
        let xml = api_calls(&base, source)
            .into_iter()
            .find(|c| c.document.is_some())
            .unwrap()
            .into_request();
        let raw = String::from_utf8_lossy(xml.raw()).into_owned();
        assert!(raw.contains("Content-Type: application/xml"), "{raw}");
        assert!(raw.ends_with(r#"<?xml version="1.0"?><a>1</a>"#), "{raw}");
    }

    #[test]
    fn malformed_source_is_survived() {
        for source in [
            "x.get(",
            "x.get(`${",
            "x.get('a",
            "x.post(`/é${`${",
            "fetch({url:",
            "a={b:{c:",
            "x.post('/a/b',é)",
            "host=`",
            "x.get(((((",
            "x.open('GET',)",
        ] {
            found(source);
        }
    }

    #[test]
    fn requests_are_well_formed() {
        let base: Url = "http://t.test:81/app.js".parse().unwrap();
        let call = api_calls(&base, "h.post('/api/x?v=1',{email:a,userId:b})").remove(0);
        let request = call.into_request();
        let raw = String::from_utf8_lossy(request.raw()).into_owned();
        assert!(
            raw.starts_with("POST /api/x?v=1 HTTP/1.1\r\nHost: t.test:81\r\n"),
            "{raw}"
        );
        assert!(
            raw.ends_with(r#"{"email":"vane@example.com","userId":1}"#),
            "{raw}"
        );
    }
}
