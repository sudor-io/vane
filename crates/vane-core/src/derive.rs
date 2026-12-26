//! Insertion-point derivation: (request, config) → points. Pure and
//! unit/proptested. Ranges are byte offsets into `request.raw()`;
//! splicing `base_value` back into any point's range reproduces the
//! original bytes (round-trip property).

use crate::config::InsertionPointConfig;
use crate::http::{ParsedRequest, Request};
use crate::insertion::{InsertionKind, InsertionPoint};
use std::collections::{HashMap, HashSet};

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
            ips.push(InsertionPoint::splice(
                InsertionKind::EntireBody,
                "(body)",
                raw[body.start..body.end].to_vec(),
                body,
            ));
        }
    }
    if kinds.contains("url_path_filename") {
        derive_path_filename(raw, parsed, &mut ips);
    }
    if kinds.contains("url_path_folder") {
        derive_path_folders(raw, parsed, &mut ips);
    }
    if kinds.contains("param_name_url") {
        derive_param_names(raw, parsed, false, &mut ips);
    }
    if kinds.contains("param_name_body") {
        derive_param_names(raw, parsed, true, &mut ips);
    }
    if kinds.contains("param_xml") || kinds.contains("param_xml_attr") {
        derive_xml(
            raw,
            parsed,
            kinds.contains("param_xml"),
            kinds.contains("param_xml_attr"),
            &mut ips,
        );
    }
    if kinds.contains("param_multipart") {
        derive_multipart(raw, parsed, &mut ips);
    }
    if kinds.contains("graphql") {
        derive_graphql(raw, parsed, &mut ips);
    }
    if kinds.contains("header") {
        derive_added_headers(raw, parsed, kinds.contains("header_extended"), &mut ips);
    }

    // Recursive derivation (JSON containing a URL containing a param, …) and
    // cross-location swapping run as transform stages over the derived set.
    if cfg.use_nested {
        derive_nested_points(raw, &mut ips, cfg.nested_depth);
    }
    if cfg.use_location_swapping {
        derive_swapped_points(raw, parsed, &mut ips);
    }

    let encoded: Vec<_> = ips.iter().filter_map(InsertionPoint::in_base64).collect();
    ips.extend(encoded);
    ips.retain(|ip| !skipped(ip, cfg));
    ips.truncate(cfg.max_per_request);
    ips
}

fn skipped(ip: &InsertionPoint, cfg: &InsertionPointConfig) -> bool {
    let name = ip.name.to_ascii_lowercase();
    cfg.skip_parameters.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        name == p || name.ends_with(&format!(".{p}")) || name.starts_with(&format!("{p}@"))
    })
}

/// Points for a cookie that the session adds when the request is sent, and
/// that the request itself therefore does not show.
pub fn session_cookie_points(
    request: &Request,
    name: &str,
    value: &str,
    cfg: &InsertionPointConfig,
) -> Vec<InsertionPoint> {
    let (raw, parsed) = (request.raw(), request.parsed());
    if !cfg.kinds.iter().any(|k| k == "param_cookie") {
        return Vec::new();
    }
    let kind = InsertionKind::ParamCookie;
    let mut point = match cookie_line_end(raw, parsed) {
        Some(end) => {
            InsertionPoint::appended(kind, name, end, format!("; {name}=").into_bytes(), false)
        }
        None => {
            let end = parsed.head.end.saturating_sub(2);
            InsertionPoint::added_header(kind, name, end, format!("Cookie: {name}=").into_bytes())
        }
    };
    point.base_value = value.as_bytes().to_vec();
    // A value kept as base64 is only read in that form.
    let point = point.in_base64().unwrap_or(point);
    if skipped(&point, cfg) {
        return Vec::new();
    }
    vec![point]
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
            ips.push(InsertionPoint::splice(
                InsertionKind::ParamUrl,
                percent_decode(&k),
                v.clone().into_bytes(),
                value_start..value_end,
            ));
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
            ips.push(InsertionPoint::splice(
                InsertionKind::ParamBody,
                percent_decode(&k),
                v.clone().into_bytes(),
                value_start..value_end,
            ));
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
                ips.push(InsertionPoint::splice(
                    InsertionKind::ParamCookie,
                    name,
                    seg[eq + 1..].to_vec(),
                    seg_start + eq + 1..seg_start + seg.len(),
                ));
            }
        }
    }
}

fn derive_json(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    let is_json = header_value(parsed, "content-type")
        .map(|v| v.contains("json"))
        .unwrap_or(false);
    if !is_json {
        return;
    }
    let body = parsed.body.clone();
    if body.end > raw.len() || body.start >= body.end {
        return;
    }
    for leaf in crate::json_spans::leaves(&raw[body.clone()]) {
        let range = body.start + leaf.range.start..body.start + leaf.range.end;
        ips.push(InsertionPoint::splice(
            InsertionKind::ParamJson,
            leaf.path,
            raw[range.clone()].to_vec(),
            range,
        ));
    }
}

fn header_value<'a>(parsed: &'a ParsedRequest, lower_name: &str) -> Option<&'a str> {
    parsed
        .headers
        .iter()
        .find(|h| h.name == lower_name)
        .map(|h| h.value.as_str())
}

const INJECTABLE_HEADERS: &[&str] = &[
    "user-agent",
    "referer",
    "x-forwarded-for",
    "x-forwarded-host",
    "origin",
    "accept-language",
];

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
        ips.push(InsertionPoint::splice(
            InsertionKind::Header,
            String::from_utf8_lossy(&line[..colon]).trim().to_string(),
            raw[v_start..v_end].to_vec(),
            v_start..v_end,
        ));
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
        ips.push(InsertionPoint::splice(
            InsertionKind::UrlPathFilename,
            "(filename)",
            filename.as_bytes().to_vec(),
            start..end,
        ));
    }
}

// ---------------------------------------------------------- nested derivation
//
// Nested points recurse into values that themselves contain a structure:
// a URL in a parameter, a form-encoded string in a JSON field, JSON inside a
// percent-encoded value. The decoded text is mapped back to raw byte offsets so
// the splice model still works: a payload lands inside the encoded value and
// the server decodes it exactly as it would an ordinary parameter.

/// Expand nested points, processing only the points added by the previous
/// iteration so a depth bound terminates recursion.
fn derive_nested_points(raw: &[u8], ips: &mut Vec<InsertionPoint>, depth: usize) {
    // The fields of a body that was understood are points already.
    let body_known = ips
        .iter()
        .any(|ip| matches!(ip.kind, InsertionKind::ParamBody | InsertionKind::ParamJson));
    let mut processed = 0;
    for _ in 0..depth.max(1) {
        let end = ips.len();
        if processed >= end {
            break;
        }
        let parents: Vec<InsertionPoint> = ips[processed..end].to_vec();
        processed = end;
        for parent in parents {
            if body_known && parent.kind == InsertionKind::EntireBody {
                continue;
            }
            derive_nested_for(raw, &parent, ips);
        }
    }
}

fn derive_nested_for(raw: &[u8], parent: &InsertionPoint, ips: &mut Vec<InsertionPoint>) {
    if parent.range.start >= parent.range.end || parent.range.end > raw.len() {
        return;
    }
    let value = &raw[parent.range.clone()];
    let (decoded, map) = decode_with_map(value);
    let Ok(text) = std::str::from_utf8(&decoded) else {
        return;
    };
    let cx = NestedCtx {
        raw,
        map: &map,
        base: parent.range.start,
        raw_len: value.len(),
        parent,
    };
    let mut nested = Vec::new();
    if text.trim_start().starts_with('{') || text.trim_start().starts_with('[') {
        derive_nested_json(text, &cx, &mut nested);
    } else if let Some(qpos) = text.find('?') {
        derive_nested_pairs(
            text,
            qpos + 1,
            Some(b'#'),
            InsertionKind::ParamUrl,
            &cx,
            &mut nested,
        );
    } else if text.contains('&') && text.contains('=') {
        derive_nested_pairs(text, 0, None, InsertionKind::ParamBody, &cx, &mut nested);
    }
    ips.extend(nested);
}

/// Raw-byte mapping for one parent value: decoded offsets inside `map` point
/// back into `raw`, so nested points can still be expressed as splices.
struct NestedCtx<'a> {
    raw: &'a [u8],
    map: &'a [usize],
    base: usize,
    raw_len: usize,
    parent: &'a InsertionPoint,
}

impl NestedCtx<'_> {
    /// Map a decoded sub-range back to an absolute raw byte range.
    fn range(&self, dstart: usize, dend: usize) -> std::ops::Range<usize> {
        let start = self.map.get(dstart).copied().unwrap_or(self.raw_len);
        let end = if dend < self.map.len() {
            self.map[dend]
        } else {
            self.raw_len
        };
        self.base + start..self.base + end.max(start)
    }

    fn point(
        &self,
        kind: InsertionKind,
        name: &str,
        range: std::ops::Range<usize>,
    ) -> InsertionPoint {
        InsertionPoint::splice(
            kind,
            format!("{}.{}", self.parent.name, name),
            self.raw[range.clone()].to_vec(),
            range,
        )
    }
}

/// Percent-decode a value, keeping for each decoded byte the raw offset it
/// came from. `map[i]` is the raw index of decoded byte `i`.
fn decode_with_map(value: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let hex = |b: u8| (b as char).to_digit(16);
    let mut decoded = Vec::with_capacity(value.len());
    let mut map = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        if value[i] == b'%' && i + 2 < value.len() {
            if let (Some(h), Some(l)) = (hex(value[i + 1]), hex(value[i + 2])) {
                decoded.push((h * 16 + l) as u8);
                map.push(i);
                i += 3;
                continue;
            }
        }
        decoded.push(if value[i] == b'+' { b' ' } else { value[i] });
        map.push(i);
        i += 1;
    }
    (decoded, map)
}

fn derive_nested_pairs(
    text: &str,
    start: usize,
    stop_at: Option<u8>,
    kind: InsertionKind,
    cx: &NestedCtx<'_>,
    out: &mut Vec<InsertionPoint>,
) {
    let bytes = text.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        let mut end = i;
        while end < bytes.len()
            && bytes[end] != b'&'
            && !matches!(stop_at, Some(s) if bytes[end] == s)
        {
            end += 1;
        }
        let seg = &text[i..end];
        if let Some(eq) = seg.find('=') {
            let name = &seg[..eq];
            if !name.is_empty() {
                let range = cx.range(i + eq + 1, end);
                if range.start < range.end {
                    out.push(cx.point(kind, &percent_decode(name), range));
                }
            }
        }
        if end >= bytes.len() || matches!(stop_at, Some(s) if bytes[end] == s) {
            break;
        }
        i = end + 1;
    }
}

fn derive_nested_json(text: &str, cx: &NestedCtx<'_>, out: &mut Vec<InsertionPoint>) {
    let Ok(serde_json::Value::Object(obj)) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    let bytes = text.as_bytes();
    for (k, v) in obj {
        if !matches!(
            v,
            serde_json::Value::String(_) | serde_json::Value::Number(_)
        ) {
            continue;
        }
        let Ok(literal) = serde_json::to_string(&v) else {
            continue;
        };
        let needle = format!("\"{k}\"");
        let Some(kpos) = text.find(&needle) else {
            continue;
        };
        let mut i = kpos + needle.len();
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b':') {
            i += 1;
        }
        if text[i..].starts_with(&literal) {
            let range = cx.range(i, i + literal.len());
            out.push(cx.point(InsertionKind::ParamJson, &k, range));
        }
    }
}

// --------------------------------------------------------- location swapping
//
// Location swapping: take a parameter discovered in one location and
// also deliver it through each other location the request can carry (query,
// form body, cookie). The appended point inserts `<sep><name>=<payload>` at the
// end of the target location; when the request has no body, a form body and
// Content-Type are introduced so the swapped parameter is actually parsed.

struct SwapSpot {
    kind: InsertionKind,
    position: usize,
    separator: Vec<u8>,
    create_form_body: bool,
}

impl SwapSpot {
    fn prefix(&self, name: &str) -> Vec<u8> {
        let mut prefix = if self.create_form_body {
            Vec::new()
        } else {
            self.separator.clone()
        };
        prefix.extend_from_slice(name.as_bytes());
        prefix.push(b'=');
        prefix
    }
}

fn derive_swapped_points(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    let target_start = parsed.method.len() + 1;
    let target_end = target_start + parsed.target.len();
    if target_end > raw.len() {
        return;
    }

    let form_content_type = parsed
        .headers
        .iter()
        .find(|h| h.name == "content-type")
        .map(|h| h.value.contains("application/x-www-form-urlencoded"))
        .unwrap_or(false);
    let any_content_type = parsed.headers.iter().any(|h| h.name == "content-type");
    let has_body = parsed.body.end > parsed.body.start;

    let mut spots: Vec<SwapSpot> = Vec::new();
    spots.push(SwapSpot {
        kind: InsertionKind::ParamUrl,
        position: target_end,
        separator: if parsed.target.contains('?') {
            b"&".to_vec()
        } else {
            b"?".to_vec()
        },
        create_form_body: false,
    });
    if form_content_type && has_body {
        spots.push(SwapSpot {
            kind: InsertionKind::ParamBody,
            position: parsed.body.end,
            separator: b"&".to_vec(),
            create_form_body: false,
        });
    } else if !any_content_type && !has_body {
        spots.push(SwapSpot {
            kind: InsertionKind::ParamBody,
            position: raw.len(),
            separator: Vec::new(),
            create_form_body: true,
        });
    }
    // Cookie sinks are common and the session jar applies cookies at send time,
    // so the recorded request usually has no `Cookie` line to append to. Fall
    // back to synthesising one at the end of the head; the payload rides inside
    // the header value and the server parses it exactly as a normal cookie.
    let (cookie_position, cookie_separator, cookie_synth) = match cookie_line_end(raw, parsed) {
        Some(position) => (position, b"; ".to_vec(), false),
        None => (
            parsed.head.end.saturating_sub(2),
            b"Cookie: ".to_vec(),
            true,
        ),
    };
    spots.push(SwapSpot {
        kind: InsertionKind::ParamCookie,
        position: cookie_position,
        separator: cookie_separator,
        create_form_body: false,
    });

    let mut names: HashMap<InsertionKind, HashSet<String>> = HashMap::new();
    for ip in ips.iter() {
        names
            .entry(ip.kind)
            .or_default()
            .insert(ip.name.to_ascii_lowercase());
    }

    let sources: Vec<InsertionPoint> = ips.clone();
    let mut added: Vec<InsertionPoint> = Vec::new();
    for src in &sources {
        if !matches!(
            src.kind,
            InsertionKind::ParamUrl | InsertionKind::ParamBody | InsertionKind::ParamCookie
        ) || !src.prefix.is_empty()
        {
            continue;
        }
        for spot in &spots {
            if spot.kind == src.kind {
                continue;
            }
            let lower = src.name.to_ascii_lowercase();
            if names
                .get(&spot.kind)
                .map(|s| s.contains(&lower))
                .unwrap_or(false)
            {
                continue; // target location already carries this parameter
            }
            let name = format!("{}@{}", src.name, spot.kind.as_str());
            if added
                .iter()
                .any(|p| p.kind == spot.kind && p.name.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            let mut point = InsertionPoint::appended(
                spot.kind,
                name,
                spot.position,
                spot.prefix(&src.name),
                spot.create_form_body,
            );
            if spot.kind == InsertionKind::ParamCookie && cookie_synth {
                // A new header line must end in CRLF, or the blank line that
                // terminates the head (and with it the body) is lost.
                point.suffix = b"\r\n".to_vec();
            }
            added.push(point);
        }
    }
    ips.extend(added);
}

fn cookie_line_end(raw: &[u8], parsed: &ParsedRequest) -> Option<usize> {
    let head = &raw[..parsed.head.end.min(raw.len())];
    let line_start = find_header_line(head, "cookie")?;
    find_subslice(raw, b"\r\n", line_start)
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

// ------------------------------------------------- additional derivations

/// Absolute offset of the request target in the raw bytes.
fn target_offset(raw: &[u8], parsed: &ParsedRequest) -> usize {
    let guess = parsed.method.len() + 1;
    if raw.get(guess..guess + parsed.target.len()) == Some(parsed.target.as_bytes()) {
        guess
    } else {
        find_subslice(raw, parsed.target.as_bytes(), 0).unwrap_or(0)
    }
}

/// Each directory segment of the path (REST ids, tenant slugs, locales).
/// The final segment is the filename point and is not repeated here.
fn derive_path_folders(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    let path = parsed.target.split('?').next().unwrap_or("");
    if !path.starts_with('/') {
        return;
    }
    let base = target_offset(raw, parsed);
    let last_slash = path.rfind('/').unwrap_or(0);
    let mut pos = 1usize;
    let mut n = 0usize;
    while pos <= last_slash {
        let end = path[pos..].find('/').map(|e| pos + e).unwrap_or(path.len());
        if end > last_slash {
            break;
        }
        if end > pos {
            n += 1;
            let range = base + pos..base + end;
            if range.end <= raw.len() {
                ips.push(InsertionPoint::splice(
                    InsertionKind::UrlPathFolder,
                    format!("(folder {n})"),
                    raw[range.clone()].to_vec(),
                    range,
                ));
            }
        }
        pos = end + 1;
    }
}

/// Parameter *names* in the query string or form body.
fn derive_param_names(
    raw: &[u8],
    parsed: &ParsedRequest,
    body: bool,
    ips: &mut Vec<InsertionPoint>,
) {
    let (text, start, kind) = if body {
        let is_form = header_value(parsed, "content-type")
            .map(|v| v.contains("application/x-www-form-urlencoded"))
            .unwrap_or(false);
        if !is_form || parsed.body.end > raw.len() {
            return;
        }
        let Ok(t) = std::str::from_utf8(&raw[parsed.body.clone()]) else {
            return;
        };
        (
            t.to_string(),
            parsed.body.start,
            InsertionKind::ParamNameBody,
        )
    } else {
        let Some(q) = parsed.target.find('?') else {
            return;
        };
        (
            parsed.target[q + 1..].to_string(),
            target_offset(raw, parsed) + q + 1,
            InsertionKind::ParamNameUrl,
        )
    };
    let mut cursor = start;
    for seg in text.split('&') {
        let name_len = seg.find('=').unwrap_or(seg.len());
        if name_len > 0 && cursor + name_len <= raw.len() {
            let range = cursor..cursor + name_len;
            ips.push(InsertionPoint::splice(
                kind,
                percent_decode(&seg[..name_len]),
                raw[range.clone()].to_vec(),
                range,
            ));
        }
        cursor += seg.len() + 1;
    }
}

/// XML element text (leaf elements, including CDATA content) and attribute
/// values. Handles declarations, comments, DOCTYPE (with internal subset),
/// namespaces, and self-closing tags.
fn derive_xml(
    raw: &[u8],
    parsed: &ParsedRequest,
    elements: bool,
    attributes: bool,
    ips: &mut Vec<InsertionPoint>,
) {
    let is_xml = header_value(parsed, "content-type")
        .map(|v| v.contains("xml"))
        .unwrap_or(false);
    let body = parsed.body.clone();
    if !is_xml || body.start >= body.end || body.end > raw.len() {
        return;
    }
    let b = &raw[body.clone()];
    struct Open {
        name: String,
        has_child: bool,
        text: Option<std::ops::Range<usize>>,
    }
    let mut stack: Vec<Open> = Vec::new();
    let mut i = 0usize;
    let trim = |r: std::ops::Range<usize>| -> Option<std::ops::Range<usize>> {
        let mut s = r.start;
        let mut e = r.end;
        while s < e && b[s].is_ascii_whitespace() {
            s += 1;
        }
        while e > s && b[e - 1].is_ascii_whitespace() {
            e -= 1;
        }
        (e > s).then_some(s..e)
    };
    while i < b.len() {
        if b[i] != b'<' {
            let end = b[i..]
                .iter()
                .position(|c| *c == b'<')
                .map(|p| i + p)
                .unwrap_or(b.len());
            if let (Some(top), Some(r)) = (stack.last_mut(), trim(i..end)) {
                top.text.get_or_insert(r);
            }
            i = end;
            continue;
        }
        let rest = &b[i..];
        if rest.starts_with(b"<?") {
            i = find_subslice(b, b"?>", i).map(|p| p + 2).unwrap_or(b.len());
        } else if rest.starts_with(b"<!--") {
            i = find_subslice(b, b"-->", i)
                .map(|p| p + 3)
                .unwrap_or(b.len());
        } else if rest.starts_with(b"<![CDATA[") {
            let start = i + 9;
            let end = find_subslice(b, b"]]>", start).unwrap_or(b.len());
            if let Some(top) = stack.last_mut() {
                if end > start {
                    top.text.get_or_insert(start..end);
                }
            }
            i = (end + 3).min(b.len());
        } else if rest.starts_with(b"<!") {
            // DOCTYPE, possibly with an internal subset `[ ... ]`.
            let close = b[i..].iter().position(|c| *c == b'>').map(|p| i + p);
            let bracket = b[i..].iter().position(|c| *c == b'[').map(|p| i + p);
            i = match (bracket, close) {
                (Some(br), Some(cl)) if br < cl => find_subslice(b, b"]>", br)
                    .map(|p| p + 2)
                    .unwrap_or(b.len()),
                (_, Some(cl)) => cl + 1,
                _ => b.len(),
            };
        } else if rest.starts_with(b"</") {
            let close = b[i..]
                .iter()
                .position(|c| *c == b'>')
                .map(|p| i + p)
                .unwrap_or(b.len());
            if let Some(open) = stack.pop() {
                if elements && !open.has_child {
                    if let Some(r) = open.text {
                        let range = body.start + r.start..body.start + r.end;
                        ips.push(InsertionPoint::splice(
                            InsertionKind::ParamXml,
                            open.name.clone(),
                            raw[range.clone()].to_vec(),
                            range,
                        ));
                    }
                }
            }
            i = close + 1;
        } else {
            // Start tag: name, attributes, optional self-close.
            let mut j = i + 1;
            while j < b.len() && !b[j].is_ascii_whitespace() && b[j] != b'>' && b[j] != b'/' {
                j += 1;
            }
            let name = String::from_utf8_lossy(&b[i + 1..j]).to_string();
            if let Some(parent) = stack.last_mut() {
                parent.has_child = true;
            }
            // Attributes.
            loop {
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j >= b.len() || b[j] == b'>' || b[j] == b'/' {
                    break;
                }
                let an_start = j;
                while j < b.len() && b[j] != b'=' && !b[j].is_ascii_whitespace() && b[j] != b'>' {
                    j += 1;
                }
                let attr = String::from_utf8_lossy(&b[an_start..j]).to_string();
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j >= b.len() || b[j] != b'=' {
                    continue;
                }
                j += 1;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                let Some(&q) = b.get(j) else { break };
                if q != b'"' && q != b'\'' {
                    break;
                }
                let v_start = j + 1;
                let v_end = b[v_start..]
                    .iter()
                    .position(|c| *c == q)
                    .map(|p| v_start + p)
                    .unwrap_or(b.len());
                if attributes && !attr.starts_with("xmlns") {
                    let range = body.start + v_start..body.start + v_end;
                    ips.push(InsertionPoint::splice(
                        InsertionKind::ParamXmlAttribute,
                        format!("{name}@{attr}"),
                        raw[range.clone()].to_vec(),
                        range,
                    ));
                }
                j = v_end + 1;
            }
            let self_closing = b.get(j) == Some(&b'/');
            let close = b[j.min(b.len())..]
                .iter()
                .position(|c| *c == b'>')
                .map(|p| j + p)
                .unwrap_or(b.len());
            if !self_closing {
                stack.push(Open {
                    name,
                    has_child: false,
                    text: None,
                });
            }
            i = close + 1;
        }
    }
}

/// `multipart/form-data` part values and file names.
fn derive_multipart(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    let Some(ct) = header_value(parsed, "content-type") else {
        return;
    };
    if !ct.contains("multipart/") {
        return;
    }
    let Some(boundary) = ct.split(';').find_map(|p| {
        let p = p.trim();
        p.strip_prefix("boundary=")
            .map(|b| b.trim_matches('"').to_string())
    }) else {
        return;
    };
    let body = parsed.body.clone();
    if body.end > raw.len() {
        return;
    }
    let delim = format!("--{boundary}");
    let mut pos = match find_subslice(raw, delim.as_bytes(), body.start) {
        Some(p) => p,
        None => return,
    };
    loop {
        let after = pos + delim.len();
        if raw.get(after..after + 2) == Some(b"--") {
            break; // closing delimiter
        }
        let part_start = after + 2; // CRLF
        let Some(headers_end) = find_subslice(raw, b"\r\n\r\n", part_start) else {
            break;
        };
        let Some(next) = find_subslice(raw, format!("\r\n{delim}").as_bytes(), headers_end) else {
            break;
        };
        let headers = String::from_utf8_lossy(&raw[part_start..headers_end]).to_string();
        let disposition = headers
            .split("\r\n")
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition:"));
        if let Some(line) = disposition {
            let attr = |key: &str| -> Option<(String, usize, usize)> {
                let needle = format!("{key}=\"");
                let lower = line.to_ascii_lowercase();
                let mut from = 0;
                while let Some(rel) = lower[from..].find(&needle) {
                    let at = from + rel;
                    // `name=` must not match inside `filename=`.
                    let ok = at == 0 || !lower.as_bytes()[at - 1].is_ascii_alphanumeric();
                    if ok {
                        let vs = at + needle.len();
                        let ve = line[vs..].find('"').map(|e| vs + e)?;
                        return Some((line[vs..ve].to_string(), vs, ve));
                    }
                    from = at + needle.len();
                }
                None
            };
            let line_off = part_start + headers.find(line).unwrap_or(0);
            if let Some((name, _, _)) = attr("name") {
                let vrange = headers_end + 4..next;
                ips.push(InsertionPoint::splice(
                    InsertionKind::ParamMultipart,
                    name.clone(),
                    raw[vrange.clone()].to_vec(),
                    vrange,
                ));
                if let Some((fname, vs, ve)) = attr("filename") {
                    let range = line_off + vs..line_off + ve;
                    ips.push(InsertionPoint::splice(
                        InsertionKind::ParamMultipart,
                        format!("{name}.filename"),
                        fname.into_bytes(),
                        range,
                    ));
                }
            }
        }
        pos = next + 2;
    }
}

/// GraphQL string arguments inside a JSON `{"query": "..."}` body. Each
/// argument literal is a point; the payload is escaped for GraphQL and then
/// for JSON when spliced (see the `GraphQl` encoding in vane-checks).
fn derive_graphql(raw: &[u8], parsed: &ParsedRequest, ips: &mut Vec<InsertionPoint>) {
    let is_json = header_value(parsed, "content-type")
        .map(|v| v.contains("json"))
        .unwrap_or(false);
    let body = parsed.body.clone();
    if !is_json || body.end > raw.len() || body.start >= body.end {
        return;
    }
    for leaf in crate::json_spans::leaves(&raw[body.clone()]) {
        if !(leaf.path == "query" || leaf.path.ends_with(".query")) {
            continue;
        }
        let lit_start = body.start + leaf.range.start + 1; // after opening quote
        let lit_end = body.start + leaf.range.end - 1;
        if lit_end <= lit_start {
            continue;
        }
        let (text, map) = json_unescape_with_map(&raw[lit_start..lit_end]);
        let t = text.as_bytes();
        let mut i = 0;
        let mut last_ident = String::new();
        while i < t.len() {
            match t[i] {
                b'#' => {
                    while i < t.len() && t[i] != b'\n' {
                        i += 1;
                    }
                }
                b'"' if t[i..].starts_with(b"\"\"\"") => {
                    i = find_subslice(t, b"\"\"\"", i + 3)
                        .map(|p| p + 3)
                        .unwrap_or(t.len());
                }
                b'"' => {
                    let s = i + 1;
                    let mut j = s;
                    while j < t.len() && t[j] != b'"' {
                        j += if t[j] == b'\\' { 2 } else { 1 };
                    }
                    let e = j.min(t.len());
                    if e >= s && !last_ident.is_empty() {
                        let rs = lit_start + map.get(s).copied().unwrap_or(lit_end - lit_start);
                        let re = lit_start + map.get(e).copied().unwrap_or(lit_end - lit_start);
                        if re >= rs {
                            ips.push(InsertionPoint::splice(
                                InsertionKind::GraphQl,
                                last_ident.clone(),
                                raw[rs..re].to_vec(),
                                rs..re,
                            ));
                        }
                    }
                    i = e + 1;
                }
                c if c.is_ascii_alphabetic() || c == b'_' => {
                    let s = i;
                    while i < t.len() && (t[i].is_ascii_alphanumeric() || t[i] == b'_') {
                        i += 1;
                    }
                    let ident = String::from_utf8_lossy(&t[s..i]).to_string();
                    let mut k = i;
                    while k < t.len() && t[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if t.get(k) == Some(&b':') {
                        last_ident = ident;
                    }
                }
                _ => i += 1,
            }
        }
    }
}

/// Unescape JSON string content, mapping each decoded byte to the raw offset
/// (relative to `raw`) where its escape or character started. `map` has one
/// extra trailing entry for the end position.
fn json_unescape_with_map(raw: &[u8]) -> (String, Vec<usize>) {
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut map = Vec::with_capacity(raw.len() + 1);
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            let start = i;
            let decoded: Vec<u8> = match raw[i + 1] {
                b'n' => vec![b'\n'],
                b't' => vec![b'\t'],
                b'r' => vec![b'\r'],
                b'b' => vec![8],
                b'f' => vec![12],
                b'u' if i + 6 <= raw.len() => {
                    let hex = std::str::from_utf8(&raw[i + 2..i + 6]).unwrap_or("0");
                    let c = u32::from_str_radix(hex, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .unwrap_or('?');
                    i += 4;
                    c.to_string().into_bytes()
                }
                other => vec![other],
            };
            i += 2;
            for byte in decoded {
                out.push(byte);
                map.push(start);
            }
        } else {
            out.push(raw[i]);
            map.push(i);
            i += 1;
        }
    }
    map.push(raw.len());
    (String::from_utf8_lossy(&out).into_owned(), map)
}

/// Header points for commonly processed headers the request does not carry
/// (`User-Agent`, `Referer`; with `header_extended` also the forwarding and
/// routing headers). Each synthesises a full header line.
fn derive_added_headers(
    raw: &[u8],
    parsed: &ParsedRequest,
    extended: bool,
    ips: &mut Vec<InsertionPoint>,
) {
    let end = parsed.head.end;
    if end < 4 || raw.get(end - 4..end) != Some(b"\r\n\r\n") {
        return;
    }
    let mut names: Vec<&str> = vec!["User-Agent", "Referer"];
    if extended {
        names.extend([
            "X-Forwarded-For",
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
            "X-Real-IP",
            "Origin",
            "X-Original-URL",
            "True-Client-IP",
        ]);
    }
    for name in names {
        let lower = name.to_ascii_lowercase();
        if parsed.headers.iter().any(|h| h.name == lower) {
            continue;
        }
        ips.push(InsertionPoint::added_header(
            InsertionKind::Header,
            name,
            end - 2,
            format!("{name}: ").into_bytes(),
        ));
    }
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

    #[test]
    fn skip_list_matches_nested_suffix_and_swapped_prefix() {
        let raw =
            "GET /proxy?next=%2Fsearch%3Fq%3Dhello&tenant=guest HTTP/1.1\r\nHost: t.test\r\n\r\n";
        let r = req_url(
            raw,
            "http://t.test/proxy?next=%2Fsearch%3Fq%3Dhello&tenant=guest",
        );
        let mut c = cfg(&["param_url"]);
        c.use_nested = true;
        c.use_location_swapping = true;
        c.skip_parameters = vec!["q".into(), "tenant".into()];

        let ips = derive_insertion_points(&r, &c);
        assert!(
            ips.iter()
                .all(|ip| ip.name != "next.q" && !ip.name.starts_with("tenant@")),
            "skip list must cover nested and swapped names: {:?}",
            ips.iter().map(|ip| &ip.name).collect::<Vec<_>>()
        );
        assert!(ips.iter().any(|ip| ip.name == "next"));
    }

    fn assert_roundtrip(r: &Request, ips: &[InsertionPoint]) {
        for ip in ips {
            let rebuilt = r.splice(ip.range.clone(), &ip.base_value);
            assert_eq!(
                rebuilt.raw(),
                r.raw(),
                "roundtrip failed for {} {:?}",
                ip.name,
                ip.range
            );
        }
    }

    fn req_url(raw: &str, url: &str) -> Request {
        Request::from_raw(url.parse().unwrap(), Bytes::from(raw.to_string()))
    }

    #[test]
    fn nested_url_param_derives_inner_query() {
        let raw = "GET /proxy?next=%2Fsearch%3Fq%3Dhello HTTP/1.1\r\nHost: t.test\r\n\r\n";
        let r = req_url(raw, "http://t.test/proxy?next=%2Fsearch%3Fq%3Dhello");
        let mut c = cfg(&["param_url"]);
        c.use_nested = true;

        let ips = derive_insertion_points(&r, &c);
        let nested = ips
            .iter()
            .find(|ip| ip.name == "next.q")
            .expect("nested query parameter");
        assert_eq!(nested.kind, InsertionKind::ParamUrl);
        assert_eq!(nested.base_value, b"hello");
        assert_roundtrip(&r, &ips);
    }

    #[test]
    fn nested_form_and_json_derive_inner_values() {
        let raw = "GET /x?data=user%3Dada%26role%3Duser&blob=%7B%22user%22%3A%22ada%22%7D HTTP/1.1\r\nHost: t.test\r\n\r\n";
        let r = req_url(
            raw,
            "http://t.test/x?data=user%3Dada%26role%3Duser&blob=%7B%22user%22%3A%22ada%22%7D",
        );
        let mut c = cfg(&["param_url"]);
        c.use_nested = true;

        let ips = derive_insertion_points(&r, &c);
        let form = ips
            .iter()
            .find(|ip| ip.name == "data.role")
            .expect("nested form parameter");
        assert_eq!(form.kind, InsertionKind::ParamBody);
        assert_eq!(form.base_value, b"user");

        let json = ips
            .iter()
            .find(|ip| ip.name == "blob.user")
            .expect("nested JSON parameter");
        assert_eq!(json.kind, InsertionKind::ParamJson);
        // The raw range covers the encoded quotes, so the base value is raw.
        assert_eq!(json.base_value, b"%22ada%22");
        assert_roundtrip(&r, &ips);
    }

    #[test]
    fn nested_derivation_is_opt_in() {
        let raw = "GET /proxy?next=%2Fsearch%3Fq%3Dhello HTTP/1.1\r\nHost: t.test\r\n\r\n";
        let r = req_url(raw, "http://t.test/proxy?next=%2Fsearch%3Fq%3Dhello");
        let ips = derive_insertion_points(&r, &cfg(&["param_url"]));
        assert!(
            ips.iter().all(|ip| !ip.name.contains('.')),
            "nested points must stay off unless requested: {:?}",
            ips.iter().map(|ip| &ip.name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn location_swapping_moves_params_between_existing_locations() {
        let raw = "POST /login?role=user HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nname=ada";
        let r = req_url(raw, "http://t.test/login?role=user");
        let mut c = cfg(&["param_url", "param_body"]);
        c.use_location_swapping = true;

        let ips = derive_insertion_points(&r, &c);

        let to_body = ips
            .iter()
            .find(|ip| ip.name == "role@param_body")
            .expect("query→body swap");
        assert_eq!(to_body.kind, InsertionKind::ParamBody);
        let built = to_body.build_request(&r, b"PAYLOAD");
        assert!(
            String::from_utf8_lossy(built.raw()).contains("name=ada&role=PAYLOAD"),
            "body swap did not append the parameter: {}",
            String::from_utf8_lossy(built.raw())
        );

        let to_query = ips
            .iter()
            .find(|ip| ip.name == "name@param_url")
            .expect("body→query swap");
        assert_eq!(to_query.kind, InsertionKind::ParamUrl);
        let built = to_query.build_request(&r, b"PAYLOAD");
        assert!(
            String::from_utf8_lossy(built.raw()).contains("/login?role=user&name=PAYLOAD"),
            "query swap did not append the parameter: {}",
            String::from_utf8_lossy(built.raw())
        );
        assert_roundtrip(&r, &ips);
    }

    #[test]
    fn location_swapping_creates_a_form_body_and_cookie_header_on_get() {
        let raw = "GET /profile?name=guest HTTP/1.1\r\nHost: t.test\r\n\r\n";
        let r = req_url(raw, "http://t.test/profile?name=guest");
        let mut c = cfg(&["param_url"]);
        c.use_location_swapping = true;

        let ips = derive_insertion_points(&r, &c);
        let swap = ips
            .iter()
            .find(|ip| ip.name == "name@param_body")
            .expect("query→body swap without an existing body");
        assert!(swap.create_form_body);

        let built = swap.build_request(&r, b"PAYLOAD");
        let text = String::from_utf8_lossy(built.raw());
        assert!(
            text.contains("Content-Type: application/x-www-form-urlencoded"),
            "missing form content type: {text}"
        );
        assert_eq!(
            &built.raw()[built.parsed().body.clone()],
            b"name=PAYLOAD",
            "body swap did not become the request body"
        );

        // No Cookie line existed, so the swap introduces one inside the head.
        let cookie = ips
            .iter()
            .find(|ip| ip.name == "name@param_cookie")
            .expect("query→cookie swap without an existing Cookie header");
        let built = cookie.build_request(&r, b"PAYLOAD");
        let head = &built.raw()[..built.parsed().head.end];
        assert!(
            String::from_utf8_lossy(head)
                .to_ascii_lowercase()
                .contains("cookie: name=payload"),
            "cookie swap did not add a Cookie header: {}",
            String::from_utf8_lossy(head)
        );
        assert_eq!(
            built
                .parsed()
                .headers
                .iter()
                .filter(|h| h.name == "cookie")
                .count(),
            1
        );
        assert_roundtrip(&r, &ips);
    }

    #[test]
    fn location_swapping_appends_to_an_existing_cookie_line() {
        let raw = "GET /profile?tenant=guest HTTP/1.1\r\nHost: t.test\r\nCookie: sid=abc\r\n\r\n";
        let r = req_url(raw, "http://t.test/profile?tenant=guest");
        let mut c = cfg(&["param_url"]);
        c.use_location_swapping = true;

        let ips = derive_insertion_points(&r, &c);
        let cookie = ips
            .iter()
            .find(|ip| ip.name == "tenant@param_cookie")
            .expect("query→cookie swap with an existing Cookie header");
        let built = cookie.build_request(&r, b"PAYLOAD");
        assert!(
            String::from_utf8_lossy(built.raw()).contains("Cookie: sid=abc; tenant=PAYLOAD"),
            "cookie swap did not append: {}",
            String::from_utf8_lossy(built.raw())
        );
    }

    fn values(r: &Request, ips: &[InsertionPoint]) -> Vec<(InsertionKind, String, String)> {
        ips.iter()
            .map(|ip| {
                (
                    ip.kind,
                    ip.name.clone(),
                    String::from_utf8_lossy(&r.raw()[ip.range.clone()]).to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn nested_json_bodies_are_fully_walked() {
        let body = r#"{"user":{"id":7,"name":"a\"b"},"tags":["x"],"ok":true}"#;
        let r = req(&format!(
            "POST /api HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/json\r\n\r\n{body}"
        ));
        let ips = derive_insertion_points(&r, &cfg(&["param_json"]));
        assert_roundtrip(&r, &ips);
        let names: Vec<String> = ips.iter().map(|i| i.name.clone()).collect();
        assert_eq!(names, vec!["user.id", "user.name", "tags.0", "ok"]);
    }

    #[test]
    fn xml_elements_and_attributes() {
        let body = "<?xml version=\"1.0\"?><!-- c --><order id=\"42\"><item sku='A1'>Widget</item><note><![CDATA[hi]]></note><empty/></order>";
        let r = req(&format!(
            "POST /x HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/xml\r\n\r\n{body}"
        ));
        let ips = derive_insertion_points(&r, &cfg(&["param_xml", "param_xml_attr"]));
        assert_roundtrip(&r, &ips);
        let got = values(&r, &ips);
        assert!(got.contains(&(
            InsertionKind::ParamXmlAttribute,
            "order@id".into(),
            "42".into()
        )));
        assert!(got.contains(&(
            InsertionKind::ParamXmlAttribute,
            "item@sku".into(),
            "A1".into()
        )));
        assert!(got.contains(&(InsertionKind::ParamXml, "item".into(), "Widget".into())));
        assert!(got.contains(&(InsertionKind::ParamXml, "note".into(), "hi".into())));
        assert!(
            !got.iter().any(|(_, n, _)| n == "order"),
            "non-leaf element"
        );
    }

    #[test]
    fn multipart_values_and_filenames() {
        let body = "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nfile body\r\n--XyZ--\r\n";
        let r = req(&format!(
            "POST /up HTTP/1.1\r\nHost: t.test\r\nContent-Type: multipart/form-data; boundary=XyZ\r\n\r\n{body}"
        ));
        let ips = derive_insertion_points(&r, &cfg(&["param_multipart"]));
        assert_roundtrip(&r, &ips);
        let got = values(&r, &ips);
        assert_eq!(
            got,
            vec![
                (
                    InsertionKind::ParamMultipart,
                    "title".into(),
                    "hello".into()
                ),
                (
                    InsertionKind::ParamMultipart,
                    "doc".into(),
                    "file body".into()
                ),
                (
                    InsertionKind::ParamMultipart,
                    "doc.filename".into(),
                    "a.txt".into()
                ),
            ]
        );
    }

    #[test]
    fn graphql_string_arguments() {
        let body =
            r#"{"query":"query { user(name: \"bob\", role: \"admin\") { id } }","variables":{}}"#;
        let r = req(&format!(
            "POST /graphql HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/json\r\n\r\n{body}"
        ));
        let ips = derive_insertion_points(&r, &cfg(&["graphql"]));
        assert_roundtrip(&r, &ips);
        let got = values(&r, &ips);
        assert_eq!(
            got,
            vec![
                (InsertionKind::GraphQl, "name".into(), "bob".into()),
                (InsertionKind::GraphQl, "role".into(), "admin".into()),
            ]
        );
    }

    #[test]
    fn path_folders_and_param_names() {
        let r = req("GET /api/v1/users/42?id=1&sort=asc HTTP/1.1\r\nHost: t.test\r\n\r\n");
        let ips = derive_insertion_points(&r, &cfg(&["url_path_folder", "param_name_url"]));
        assert_roundtrip(&r, &ips);
        let got: Vec<String> = values(&r, &ips).into_iter().map(|v| v.2).collect();
        assert_eq!(got, vec!["api", "v1", "users", "id", "sort"]);
    }

    #[test]
    fn added_headers_keep_the_head_terminator() {
        let r = req("POST /f HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na=1");
        let ips = derive_insertion_points(&r, &cfg(&["header"]));
        let ua = ips
            .iter()
            .find(|i| i.name == "User-Agent")
            .expect("added UA point");
        let built = ua.build_request(&r, b"PAYLOAD");
        let text = String::from_utf8_lossy(built.raw()).to_string();
        assert!(text.ends_with("User-Agent: PAYLOAD\r\n\r\na=1"), "{text}");
        assert_eq!(built.header("user-agent"), Some("PAYLOAD"));
        assert_eq!(&built.raw()[built.parsed().body.clone()], b"a=1");
    }

    #[test]
    fn synthesised_cookie_swap_keeps_the_body() {
        let r = req("POST /f?tenant=x HTTP/1.1\r\nHost: t.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na=1");
        let mut c = cfg(&["param_url", "param_body"]);
        c.use_location_swapping = true;
        let ips = derive_insertion_points(&r, &c);
        let cookie = ips
            .iter()
            .find(|i| i.kind == InsertionKind::ParamCookie)
            .expect("swapped cookie point");
        let built = cookie.build_request(&r, b"P");
        assert_eq!(&built.raw()[built.parsed().body.clone()], b"a=1");
        assert!(built.header("cookie").is_some_and(|c| c.ends_with("=P")));
    }
}
