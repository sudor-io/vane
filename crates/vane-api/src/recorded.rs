//! Requests written down elsewhere: Postman collections and HAR files.

use std::collections::HashMap;

use anyhow::{bail, Context, Result};
use serde_json::Value;
use url::Url;
use vane_core::http::Request;

use crate::{plain_request, value_to_param_string};

/// Requests taken from one file.
const MAX_REQUESTS: usize = 2000;

/// Headers that belong to the client that recorded the request, or to a login
/// that has probably ended. The scan's own session takes their place.
fn is_dropped(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with(':')
        || name.starts_with("sec-")
        || name.starts_with("if-")
        || matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "transfer-encoding"
                | "accept-encoding"
                | "accept-language"
                | "user-agent"
                | "cookie"
                | "authorization"
                | "upgrade-insecure-requests"
                | "cache-control"
                | "pragma"
                | "origin"
                | "referer"
        )
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value.get(name).and_then(Value::as_str).unwrap_or("")
}

fn list<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value
        .get(name)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn form(pairs: impl IntoIterator<Item = (String, String)>) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

const BOUNDARY: &str = "----vaneFormBoundary7MA4YWxkTrZu0gW";

/// A multipart body of `(name, value, is a file)`.
fn multipart(parts: &[(String, String, bool)]) -> String {
    let mut out = String::new();
    for (name, value, file) in parts {
        let name = name.replace('"', "%22");
        out.push_str(&format!("--{BOUNDARY}\r\n"));
        out.push_str(&match file {
            true => format!("Content-Disposition: form-data; name=\"{name}\"; filename=\"vane.txt\"\r\nContent-Type: text/plain\r\n\r\nvane\r\n"),
            false => format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"),
        });
    }
    out.push_str(&format!("--{BOUNDARY}--\r\n"));
    out
}

// ---------------------------------------------------------------- Postman

struct Collected {
    /// The host as written, before variables were filled in.
    named_host: bool,
    host: String,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

fn fill(template: &str, variables: &HashMap<String, String>) -> String {
    let mut out = template.to_string();
    // A variable may refer to another one.
    for _ in 0..4 {
        let mut next = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(open) = rest.find("{{") {
            let Some(length) = rest[open + 2..].find("}}") else {
                break;
            };
            let name = rest[open + 2..open + 2 + length].trim();
            next.push_str(&rest[..open]);
            match variables.get(name) {
                Some(value) => next.push_str(value),
                None => next.push_str(&sample(name)),
            }
            rest = &rest[open + 2 + length + 2..];
        }
        next.push_str(rest);
        if next == out {
            break;
        }
        out = next;
    }
    out
}

/// A value for a variable the file does not define.
fn sample(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    match () {
        _ if lower.contains("mail") => "vane@example.com",
        _ if lower.contains("guid") || lower.contains("uuid") => {
            "00000000-0000-4000-8000-000000000000"
        }
        _ if lower.ends_with("id") || lower.contains("int") || lower.contains("timestamp") => "1",
        _ => "vane",
    }
    .into()
}

fn variables(value: &Value, into: &mut HashMap<String, String>) {
    for v in list(value, "variable") {
        let name = match text(v, "key") {
            "" => text(v, "id"),
            key => key,
        };
        let content = v
            .get("value")
            .map(value_to_param_string)
            .unwrap_or_default();
        if !name.is_empty() && !content.is_empty() {
            into.insert(name.to_string(), content);
        }
    }
}

fn enabled(value: &Value) -> bool {
    !value
        .get("disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn pairs(values: &[Value], known: &HashMap<String, String>) -> Vec<(String, String, bool)> {
    values
        .iter()
        .filter(|v| enabled(v) && !text(v, "key").is_empty())
        .map(|v| {
            let content = v
                .get("value")
                .map(value_to_param_string)
                .unwrap_or_default();
            (
                fill(text(v, "key"), known),
                fill(&content, known),
                text(v, "type") == "file",
            )
        })
        .collect()
}

/// Host and path of an address that may start with a variable.
fn split_address(raw: &str, known: &HashMap<String, String>) -> (bool, String, String) {
    let raw = raw.trim();
    let starts_with_variable = raw.starts_with("{{");
    let unknown = starts_with_variable
        && raw[2..]
            .split("}}")
            .next()
            .is_none_or(|name| !known.contains_key(name.trim()));
    let filled = match unknown {
        // `{{baseUrl}}/users`: the target takes the variable's place.
        true => {
            let rest = raw.split_once("}}").map_or("", |(_, rest)| rest);
            return (false, String::new(), fill(rest, known));
        }
        false => fill(raw, known),
    };
    let rest = filled.split_once("://").map_or(filled.as_str(), |(_, r)| r);
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let host = rest[..at].to_ascii_lowercase();
    (!starts_with_variable, host, rest[at..].to_string())
}

fn collect(item: &Value, known: &HashMap<String, String>, out: &mut Vec<Collected>, depth: usize) {
    if depth > 32 || out.len() >= MAX_REQUESTS {
        return;
    }
    let mut known = known.clone();
    variables(item, &mut known);
    for child in list(item, "item") {
        collect(child, &known, out, depth + 1);
    }
    let Some(request) = item.get("request") else {
        return;
    };
    // The short form is just an address.
    let raw = match (request, request.get("url")) {
        (Value::String(address), _) => address.clone(),
        (_, Some(Value::String(address))) => address.clone(),
        (_, Some(address)) => {
            for v in list(address, "variable") {
                let value = v.get("value").map(value_to_param_string);
                let name = text(v, "key");
                let value = value
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| sample(name));
                known.insert(format!(":{name}"), value);
            }
            text(address, "raw").to_string()
        }
        _ => return,
    };
    let (named_host, host, path) = split_address(&raw, &known);
    let (path, query) = path.split_once('?').unwrap_or((&path, ""));
    // `/users/:id`
    let path: Vec<String> = path
        .split('/')
        .map(|part| match part.strip_prefix(':') {
            Some(name) if !name.is_empty() => {
                known.get(part).cloned().unwrap_or_else(|| sample(name))
            }
            _ => part.to_string(),
        })
        .collect();
    let mut path = path.join("/");
    if !query.is_empty() {
        path = format!("{path}?{query}");
    }
    let mut headers: Vec<(String, String)> = pairs(list(request, "header"), &known)
        .into_iter()
        .map(|(name, value, _)| (name, value))
        .collect();
    let mut kind = None;
    let body = request.get("body").unwrap_or(&Value::Null);
    let content = match text(body, "mode") {
        "raw" => {
            let content = fill(text(body, "raw"), &known);
            let language = body
                .pointer("/options/raw/language")
                .and_then(Value::as_str);
            kind = match language {
                Some("json") => Some("application/json"),
                Some("xml") => Some("application/xml"),
                None if content.trim_start().starts_with(['{', '[']) => Some("application/json"),
                None if content.trim_start().starts_with('<') => Some("application/xml"),
                _ => Some("text/plain"),
            };
            content
        }
        "urlencoded" => {
            kind = Some("application/x-www-form-urlencoded");
            form(
                pairs(list(body, "urlencoded"), &known)
                    .into_iter()
                    .map(|(name, value, _)| (name, value)),
            )
        }
        "formdata" => {
            headers.retain(|(n, _)| !n.eq_ignore_ascii_case("content-type"));
            headers.push((
                "Content-Type".into(),
                format!("multipart/form-data; boundary={BOUNDARY}"),
            ));
            multipart(&pairs(list(body, "formdata"), &known))
        }
        "graphql" => {
            kind = Some("application/json");
            let part = body.get("graphql").unwrap_or(&Value::Null);
            let mut message = serde_json::Map::new();
            message.insert("query".into(), fill(text(part, "query"), &known).into());
            if let Ok(values) = serde_json::from_str(&fill(text(part, "variables"), &known)) {
                message.insert("variables".into(), values);
            }
            Value::Object(message).to_string()
        }
        _ => String::new(),
    };
    let has_kind = headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("content-type"));
    if let Some(kind) = kind.filter(|_| !has_kind) {
        headers.push(("Content-Type".into(), kind.into()));
    }
    let method = match text(request, "method") {
        "" => "GET",
        method => method,
    };
    out.push(Collected {
        named_host,
        host,
        method: method.to_ascii_uppercase(),
        path,
        headers,
        body: content,
    });
}

/// Requests of a Postman collection, sent to the host of `target`.
///
/// A collection may also call other services. Requests whose host is written
/// out are kept only if it is the target's, or the one most requests go to.
pub fn import_postman_str(input: &str, target: &Url) -> Result<Vec<Request>> {
    let document: Value = serde_json::from_str(input).context("invalid JSON")?;
    // Exports through the API have one more level.
    let document = document.get("collection").unwrap_or(&document);
    if document.get("item").and_then(Value::as_array).is_none() {
        bail!("not a Postman collection of format 2.x: it has no `item` list");
    }
    let mut found = Vec::new();
    collect(document, &HashMap::new(), &mut found, 0);
    let own = &target[url::Position::BeforeHost..url::Position::AfterPort];
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for request in found.iter().filter(|r| r.named_host) {
        *counts.entry(&request.host).or_default() += 1;
    }
    let main = match counts.contains_key(own) {
        true => own.to_string(),
        false => counts
            .into_iter()
            .max_by_key(|(host, n)| (*n, std::cmp::Reverse(host.to_string())))
            .map(|(host, _)| host.to_string())
            .unwrap_or_default(),
    };
    let mut out = Vec::new();
    for request in &found {
        if request.named_host && request.host != main {
            tracing::warn!("skipped a request to another host: {}", request.host);
            continue;
        }
        let path = request.path.trim_start_matches('/');
        let Ok(url) = target.join(&format!("/{path}")) else {
            tracing::warn!("skipped a request with an unusable address: {path}");
            continue;
        };
        out.push(plain_request(
            &request.method,
            &url,
            request.headers.iter().filter(|(n, _)| !is_dropped(n)),
            request.body.as_bytes(),
        ));
    }
    if out.is_empty() {
        bail!("the collection contains no usable request");
    }
    Ok(out)
}

// -------------------------------------------------------------------- HAR

/// Files that take no input.
const STATIC: &[&str] = &[
    "css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico", "woff",
    "woff2", "ttf", "otf", "mp4", "webm", "mp3",
];

/// Requests of a HAR file that went to the host of `target`.
pub fn import_har_str(input: &str, target: &Url) -> Result<Vec<Request>> {
    // Some browsers write a byte order mark.
    let document: Value =
        serde_json::from_str(input.trim_start_matches('\u{feff}')).context("invalid JSON")?;
    let Some(entries) = document.pointer("/log/entries").and_then(Value::as_array) else {
        bail!("not a HAR file: it has no `log.entries` list");
    };
    let mut seen = std::collections::HashSet::new();
    let mut other_hosts = 0;
    let mut out = Vec::new();
    for entry in entries {
        let request = entry.get("request").unwrap_or(&Value::Null);
        let Ok(url) = text(request, "url").parse::<Url>() else {
            continue;
        };
        if url.host_str() != target.host_str() {
            other_hosts += 1;
            continue;
        }
        let extension = url.path().rsplit_once('.').map_or("", |(_, e)| e);
        if STATIC.contains(&extension.to_ascii_lowercase().as_str()) {
            continue;
        }
        let method = text(request, "method").to_ascii_uppercase();
        if method.is_empty() || matches!(method.as_str(), "OPTIONS" | "CONNECT") {
            continue;
        }
        let post = request.get("postData").unwrap_or(&Value::Null);
        let kind = text(post, "mimeType");
        let parameters = list(post, "params").iter().map(|p| {
            let file = p.get("fileName").is_some();
            (text(p, "name").into(), text(p, "value").into(), file)
        });
        let mut headers: Vec<(String, String)> = list(request, "headers")
            .iter()
            .map(|h| (text(h, "name").into(), text(h, "value").into()))
            .collect();
        let has_kind = |headers: &[(String, String)]| {
            headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        };
        let body = match text(post, "text") {
            "" if kind.contains("multipart") => {
                headers.retain(|(n, _)| !n.eq_ignore_ascii_case("content-type"));
                headers.push((
                    "Content-Type".into(),
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                ));
                multipart(&parameters.collect::<Vec<_>>())
            }
            "" => form(parameters.map(|(n, v, _)| (n, v))),
            content => content.to_string(),
        };
        if !body.is_empty() && !kind.is_empty() && !has_kind(&headers) {
            headers.push(("Content-Type".into(), kind.into()));
        }
        let mut address = target.clone();
        address.set_path(url.path());
        address.set_query(url.query());
        address.set_fragment(None);
        if !seen.insert((method.clone(), address.to_string(), body.clone())) {
            continue;
        }
        out.push(plain_request(
            &method,
            &address,
            headers.iter().filter(|(n, _)| !is_dropped(n)),
            body.as_bytes(),
        ));
        if out.len() == MAX_REQUESTS {
            break;
        }
    }
    if out.is_empty() {
        bail!(
            "the HAR file has no request to {} ({other_hosts} went to other hosts)",
            target.host_str().unwrap_or("the target")
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Url {
        "http://127.0.0.1:8300/start".parse().unwrap()
    }

    #[test]
    fn collections_become_requests_to_the_target() {
        let input = serde_json::json!({
            "info": {"name": "x"},
            "variable": [{"key": "version", "value": "v2"}],
            "item": [
                {"name": "folder", "item": [
                    {"request": {"method": "PUT",
                        "header": [
                            {"key": "X-Tenant", "value": "{{version}}"},
                            {"key": "Authorization", "value": "Bearer old"},
                            {"key": "X-Off", "value": "1", "disabled": true}],
                        "url": {"raw": "{{baseUrl}}/{{version}}/users/:userId?a={{word}}",
                            "variable": [{"key": "userId", "value": "42"}]},
                        "body": {"mode": "raw", "raw": "{\"mail\":\"{{email}}\"}"}}}]},
                {"request": {"method": "POST", "url": "{{baseUrl}}/login",
                    "body": {"mode": "urlencoded", "urlencoded": [
                        {"key": "user", "value": "a b"}]}}},
                {"request": {"method": "POST", "url": "{{baseUrl}}/up",
                    "body": {"mode": "formdata", "formdata": [
                        {"key": "f", "type": "file", "src": "/home/x"}]}}},
                {"request": "https://api.example.test/ping"}
            ]
        });
        let found = import_postman_str(&input.to_string(), &target()).unwrap();
        assert_eq!(found.len(), 4);
        let put = &found[0];
        assert_eq!(put.url.as_str(), "http://127.0.0.1:8300/v2/users/42?a=vane");
        assert_eq!(put.parsed().method, "PUT");
        assert_eq!(put.header("x-tenant"), Some("v2"));
        assert!(put.header("authorization").is_none() && put.header("x-off").is_none());
        assert_eq!(put.header("content-type"), Some("application/json"));
        assert_eq!(put.body(), br#"{"mail":"vane@example.com"}"#);
        assert_eq!(found[1].body(), b"user=a+b");
        let upload = String::from_utf8_lossy(found[2].body()).into_owned();
        assert!(upload.contains("name=\"f\"; filename=\"vane.txt\""));
        assert!(!upload.contains("/home/x"));
        assert_eq!(found[3].url.path(), "/ping");
        assert!(import_postman_str("{}", &target()).is_err());
    }

    #[test]
    fn har_entries_of_other_hosts_and_files_are_left_out() {
        let entry = |method: &str, url: &str, post: Value| {
            serde_json::json!({"request": {"method": method, "url": url, "postData": post,
                "headers": [{"name": "Cookie", "value": "sid=1"}, {"name": "X-A", "value": "b"}]}})
        };
        let form = serde_json::json!({"mimeType": "application/x-www-form-urlencoded",
            "params": [{"name": "q", "value": "1"}]});
        let input = serde_json::json!({"log": {"entries": [
            entry("GET", "http://127.0.0.1:8300/a?x=1", Value::Null),
            entry("GET", "http://127.0.0.1:8300/a?x=1", Value::Null),
            entry("GET", "http://127.0.0.1:8300/app.js", Value::Null),
            entry("GET", "http://cdn.test/b", Value::Null),
            entry("POST", "http://127.0.0.1:8300/c", form),
        ]}});
        let found = import_har_str(&input.to_string(), &target()).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].parsed().target, "/a?x=1");
        assert_eq!(found[0].header("x-a"), Some("b"));
        assert!(found[0].header("cookie").is_none());
        assert_eq!(found[1].body(), b"q=1");
        assert_eq!(
            found[1].header("content-type"),
            Some("application/x-www-form-urlencoded")
        );
        assert!(import_har_str(r#"{"log":{"entries":[]}}"#, &target()).is_err());
    }
}
