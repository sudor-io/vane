//! Insertion-point derivation: (request, config) → points. Pure and
//! unit/proptested. Ranges are byte offsets into `request.raw()`;
//! splicing `base_value` back into any point's range reproduces the
//! original bytes (round-trip property).

use crate::config::InsertionPointConfig;
use crate::http::{ParsedRequest, Request};
use crate::insertion::{InsertionKind, InsertionPoint};

pub fn derive_insertion_points(req: &Request, cfg: &InsertionPointConfig) -> Vec<InsertionPoint> {
    let raw = req.raw();
    let parsed = req.parsed();
    let kinds: std::collections::HashSet<&str> = cfg.kinds.iter().map(String::as_str).collect();
    let mut ips = Vec::new();

    if kinds.contains("param_url") {
        derive_query(raw, parsed, &mut ips);
    }
    if kinds.contains("param_body") {
        derive_form_body(raw, parsed, &mut ips);
    }
    if kinds.contains("param_cookie") {
        derive_cookies(raw, parsed, &mut ips);
    }
    if kinds.contains("param_json") {
        derive_json(raw, parsed, &mut ips);
    }
    if kinds.contains("header") {
        derive_headers(raw, parsed, &mut ips);
    }
    if kinds.contains("entire_body") {
        let body = parsed.body.clone();
        if body.end > body.start && body.end <= raw.len() {
            ips.push(InsertionPoint {
                kind: InsertionKind::EntireBody,
                name: "(body)".into(),
                base_value: raw[body.start..body.end].to_vec(),
                range: body,
            });
        }
    }
    if kinds.contains("url_path_filename") {
        derive_path_filename(raw, parsed, &mut ips);
    }

    ips.retain(|ip| {
        !cfg.skip_parameters
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&ip.name))
    });
    ips.truncate(cfg.max_per_request);
    ips
}

/// Raw (not percent-decoded) pairs of an `a=1&b=2` string.
fn raw_pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (kv.to_string(), String::new()),
        })
        .collect()
}

/// Percent-decode (+ as space) for reporting names/values only.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn derive_query(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    let Some(qpos) = parsed.target.find('?') else {
        return;
    };
    let query = &parsed.target[qpos + 1..];
    let target_start = find_subslice(raw, parsed.target.as_bytes(), 0).unwrap_or(0);
    let query_abs = target_start + qpos + 1;
    let mut cursor = query_abs;
    for (k, v) in raw_pairs(query) {
        let value_start = cursor + k.len() + 1; // '=' between name and value
        let value_end = value_start + v.len();
        if value_end <= raw.len() {
            ips.push(InsertionPoint {
                kind: InsertionKind::ParamUrl,
                name: percent_decode(&k),
                base_value: v.clone().into_bytes(),
                range: value_start..value_end,
            });
        }
        cursor = value_end + 1; // '&'
    }
}

fn derive_form_body(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    let is_form = parsed
        .headers
        .iter()
        .find(|h| h.name == "content-type")
        .map(|h| h.value.contains("application/x-www-form-urlencoded"))
        .unwrap_or(false);
    if !is_form {
        return;
    }
    let body = &parsed.body;
    let Ok(body_str) = std::str::from_utf8(&raw[body.start..body.end]) else {
        return;
    };
    let trimmed = body_str.trim();
    let lead = body_str.len() - trimmed.len();
    let mut cursor = body.start + lead;
    for (k, v) in raw_pairs(trimmed) {
        let value_start = cursor + k.len() + 1;
        let value_end = value_start + v.len();
        if value_end <= raw.len() {
            ips.push(InsertionPoint {
                kind: InsertionKind::ParamBody,
                name: percent_decode(&k),
                base_value: v.clone().into_bytes(),
                range: value_start..value_end,
            });
        }
        cursor = value_end + 1;
    }
}

fn derive_cookies(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    if !parsed.headers.iter().any(|h| h.name == "cookie") {
        return;
    }
    let head = &raw[..parsed.head.end.min(raw.len())];
    let Some(line_start) = find_header_line(head, "cookie") else {
        return;
    };
    let line_end_abs = find_subslice(raw, b"\r\n", line_start).unwrap_or(raw.len());
    let value_offset = raw[line_start..line_end_abs]
        .iter()
        .position(|b| *b == b':')
        .map(|p| p + 1)
        .unwrap_or(0);
    let mut cursor = line_start + value_offset;
    while cursor < line_end_abs {
        while cursor < line_end_abs && matches!(raw[cursor], b' ' | b'\t' | b';') {
            cursor += 1;
        }
        if cursor >= line_end_abs {
            break;
        }
        let seg_start = cursor;
        while cursor < line_end_abs && raw[cursor] != b';' {
            cursor += 1;
        }
        let seg = &raw[seg_start..cursor];
        if let Some(eq) = seg.iter().position(|b| *b == b'=') {
            let name = String::from_utf8_lossy(&seg[..eq]).trim().to_string();
            if !name.is_empty() {
                ips.push(InsertionPoint {
                    kind: InsertionKind::ParamCookie,
                    name,
                    base_value: seg[eq + 1..].to_vec(),
                    range: seg_start + eq + 1..seg_start + seg.len(),
                });
            }
        }
    }
}

fn derive_json(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    let is_json = parsed
        .headers
        .iter()
        .find(|h| h.name == "content-type")
        .map(|h| h.value.contains("json"))
        .unwrap_or(false);
    if !is_json {
        return;
    }
    let body = &parsed.body;
    let Ok(body_str) = std::str::from_utf8(&raw[body.start..body.end]) else {
        return;
    };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(body_str)
    else {
        return;
    };
    for (k, v) in map {
        let literal: Option<String> = match v {
            serde_json::Value::String(s) => Some(format!("\"{s}\"")),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        };
        let Some(literal) = literal else { continue };
        let needle = format!("\"{k}\"");
        let Some(kpos) = find_subslice(raw, needle.as_bytes(), body.start) else {
            continue;
        };
        let mut i = kpos + needle.len();
        while i < body.end && (raw[i] == b' ' || raw[i] == b':') {
            i += 1;
        }
        if raw[i..body.end].starts_with(literal.as_bytes()) {
            ips.push(InsertionPoint {
                kind: InsertionKind::ParamJson,
                name: k.clone(),
                base_value: literal.clone().into_bytes(),
                range: i..i + literal.len(),
            });
        }
    }
}

const INJECTABLE_HEADERS: &[&str] = &["user-agent", "referer", "x-forwarded-for"];

fn derive_headers(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    let head = &raw[..parsed.head.end.min(raw.len())];
    for lower in INJECTABLE_HEADERS {
        if !parsed.headers.iter().any(|h| h.name == *lower) {
            continue;
        }
        let Some(line_start) = find_header_line(head, lower) else {
            continue;
        };
        let line_end_abs = find_subslice(raw, b"\r\n", line_start).unwrap_or(raw.len());
        let line = &raw[line_start..line_end_abs];
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let v_start = line_start + colon + 1;
        let mut v_end = line_end_abs;
        while v_end > v_start && matches!(raw[v_end - 1], b'\r' | b' ' | b'\t') {
            v_end -= 1;
        }
        ips.push(InsertionPoint {
            kind: InsertionKind::Header,
            name: String::from_utf8_lossy(&line[..colon]).trim().to_string(),
            base_value: raw[v_start..v_end].to_vec(),
            range: v_start..v_end,
        });
    }
}

fn derive_path_filename(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    let path = parsed.target.split('?').next().unwrap_or("/");
    let Some(slash) = path.rfind('/') else { return };
    let filename = &path[slash + 1..];
    if filename.is_empty() {
        return;
    }
    let target_start = find_subslice(raw, parsed.target.as_bytes(), 0).unwrap_or(0);
    let start = target_start + slash + 1;
    let end = start + filename.len();
    if end <= raw.len() {
        ips.push(InsertionPoint {
            kind: InsertionKind::UrlPathFilename,
            name: "(filename)".into(),
            base_value: filename.as_bytes().to_vec(),
            range: start..end,
        });
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// Case-insensitive location of a header-line start (`name:`) within the head.
fn find_header_line(head: &[u8], lower_name: &str) -> Option<usize> {
    let prefix = format!("{lower_name}:");
    let mut from = 0;
    while let Some(nl) = find_subslice(head, b"\r\n", from) {
        let line_start = nl + 2;
        let line_end = find_subslice(head, b"\r\n", line_start).unwrap_or(head.len());
        let line = &head[line_start..line_end];
        if line.len() >= prefix.len()
            && line[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        {
            return Some(line_start);
        }
        if line_end >= head.len() {
            break;
        }
        from = line_start;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn req(raw: &str) -> Request {
        let url: url::Url = "http://t.test/search?q=original&lang=en".parse().unwrap();
        Request::from_raw(url, Bytes::from(raw.to_string()))
    }

    fn cfg(kinds: &[&str]) -> InsertionPointConfig {
        InsertionPointConfig {
            kinds: kinds.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn derives_query_params_with_roundtrip_ranges() {
        let r = req("GET /search?q=original&lang=en HTTP/1.1\r\nHost: t.test\r\n\r\n");
        let ips = derive_insertion_points(&r, &cfg(&["param_url"]));
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0].name, "q");
        assert_eq!(ips[0].base_value, b"original");
        // round-trip: splice base_value back → original bytes
        for ip in &ips {
            let rebuilt = r.splice(ip.range.clone(), &ip.base_value);
            assert_eq!(rebuilt.raw(), r.raw());
        }
    }

    #[test]
    fn derives_form_body_params() {
        let raw = "POST /submit HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nname=ada&role=admin";
        let url: url::Url = "http://t.test/submit".parse().unwrap();
        let r = Request::from_raw(url, Bytes::from(raw.to_string()));
        let ips = derive_insertion_points(&r, &cfg(&["param_body"]));
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[1].base_value, b"admin");
        for ip in &ips {
            let rebuilt = r.splice(ip.range.clone(), &ip.base_value);
            assert_eq!(rebuilt.raw(), r.raw());
        }
    }

    #[test]
    fn derives_cookie_params() {
        let raw = "GET / HTTP/1.1\r\nHost: t.test\r\nCookie: theme=dark; session=abc123\r\n\r\n";
        let url: url::Url = "http://t.test/".parse().unwrap();
        let r = Request::from_raw(url, Bytes::from(raw.to_string()));
        let ips = derive_insertion_points(&r, &cfg(&["param_cookie"]));
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[1].name, "session");
        assert_eq!(ips[1].base_value, b"abc123");
        for ip in &ips {
            let rebuilt = r.splice(ip.range.clone(), &ip.base_value);
            assert_eq!(rebuilt.raw(), r.raw());
        }
    }

    #[test]
    fn derives_json_values() {
        let raw = "POST /api HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/json\r\n\r\n{\"user\": \"ada\", \"n\": 42}";
        let url: url::Url = "http://t.test/api".parse().unwrap();
        let r = Request::from_raw(url, Bytes::from(raw.to_string()));
        let ips = derive_insertion_points(&r, &cfg(&["param_json"]));
        assert_eq!(ips.len(), 2);
        // serde_json's default map is key-sorted; assert by membership.
        let by_name: std::collections::HashMap<&str, &[u8]> = ips
            .iter()
            .map(|ip| (ip.name.as_str(), ip.base_value.as_slice()))
            .collect();
        assert_eq!(by_name["user"], b"\"ada\"");
        assert_eq!(by_name["n"], b"42");
        for ip in &ips {
            let rebuilt = r.splice(ip.range.clone(), &ip.base_value);
            assert_eq!(rebuilt.raw(), r.raw());
        }
    }

    #[test]
    fn derives_headers_and_entire_body_and_filename() {
        let raw = "POST /docs/report.txt?a=1 HTTP/1.1\r\nHost: t.test\r\nUser-Agent: vane\r\nReferer: http://t.test/\r\nContent-Type: text/plain\r\n\r\nhello body";
        let url: url::Url = "http://t.test/docs/report.txt?a=1".parse().unwrap();
        let r = Request::from_raw(url, Bytes::from(raw.to_string()));
        let ips =
            derive_insertion_points(&r, &cfg(&["header", "entire_body", "url_path_filename"]));
        let kinds: Vec<&str> = ips.iter().map(|ip| ip.kind.as_str()).collect();
        assert!(kinds.contains(&"header"));
        assert!(kinds.contains(&"entire_body"));
        assert!(kinds.contains(&"url_path_filename"));
        for ip in &ips {
            let rebuilt = r.splice(ip.range.clone(), &ip.base_value);
            assert_eq!(rebuilt.raw(), r.raw(), "roundtrip failed for {}", ip.name);
        }
    }

    #[test]
    fn respects_skip_list_and_cap() {
        let r = req("GET /search?q=original&lang=en&debug=1 HTTP/1.1\r\nHost: t.test\r\n\r\n");
        let mut c = cfg(&["param_url"]);
        c.skip_parameters = vec!["lang".into()];
        c.max_per_request = 1;
        let ips = derive_insertion_points(&r, &c);
        assert_eq!(ips.len(), 1);
        assert_eq!(ips[0].name, "q");
    }
}
