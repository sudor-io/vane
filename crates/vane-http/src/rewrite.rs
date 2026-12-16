//! Ordered request/response match-replace rules applied by the HTTP stack.
//!
//! Rules are compiled once when the stack is created. Request rules run inside
//! `HttpStack::send` before hyper builds the outbound request; response rules
//! run on the normalized response before redirect handling, cookie storage,
//! traffic logging, and checks. Raw framing probes (`send_raw`) deliberately
//! bypass rewriting so smuggling/desync payload bytes stay exact.

use bytes::Bytes;
use regex::bytes::Regex;
use vane_core::config::{RewriteConfig, RewriteDirection, RewritePart};
use vane_core::http::{Request, Response};

pub(crate) struct RewriteRuntime {
    rules: Vec<CompiledRule>,
}

enum Matcher {
    Regex(Regex),
    Literal(Vec<u8>),
}

struct CompiledRule {
    direction: RewriteDirection,
    part: RewritePart,
    matcher: Matcher,
    replacement: Vec<u8>,
}

impl RewriteRuntime {
    /// Compile every enabled rule. Disabled rules are ignored (an invalid
    /// disabled pattern does not fail stack init).
    pub(crate) fn from_config(cfg: &RewriteConfig) -> Result<Option<Self>, String> {
        let mut rules = Vec::new();
        for (index, rule) in cfg.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            let number = index + 1;
            if rule.pattern.is_empty() {
                return Err(format!("rewrite rule #{number}: pattern must not be empty"));
            }
            let matcher =
                if rule.regex {
                    Matcher::Regex(Regex::new(&rule.pattern).map_err(|e| {
                        format!("rewrite rule #{number}: invalid regex pattern: {e}")
                    })?)
                } else {
                    Matcher::Literal(rule.pattern.as_bytes().to_vec())
                };
            rules.push(CompiledRule {
                direction: rule.direction,
                part: rule.part,
                matcher,
                replacement: rule.replacement.as_bytes().to_vec(),
            });
        }
        if rules.is_empty() {
            Ok(None)
        } else {
            Ok(Some(Self { rules }))
        }
    }

    pub(crate) fn rewrite_request(&self, request: &Request) -> Request {
        let mut raw = request.raw().to_vec();
        let mut changed = false;
        for rule in self
            .rules
            .iter()
            .filter(|r| r.direction == RewriteDirection::Request)
        {
            let next = apply_rule(rule, &raw);
            if next != raw {
                changed = true;
                raw = next;
            }
        }
        if !changed {
            return request.clone();
        }
        Request::from_raw(request.url.clone(), Bytes::from(raw))
    }

    pub(crate) fn rewrite_response(&self, response: &Response) -> Response {
        let original_body_len = response.body().len();
        let mut raw = response.raw().to_vec();
        let mut changed = false;
        for rule in self
            .rules
            .iter()
            .filter(|r| r.direction == RewriteDirection::Response)
        {
            let next = apply_rule(rule, &raw);
            if next != raw {
                changed = true;
                raw = next;
            }
        }
        if !changed {
            return response.clone();
        }
        let body_len = raw.len() - head_end(&raw);
        if body_len != original_body_len {
            raw = normalize_content_length(raw, body_len);
        }
        Response::from_raw(Bytes::from(raw), response.meta.clone())
    }
}

fn apply_rule(rule: &CompiledRule, raw: &[u8]) -> Vec<u8> {
    match rule.part {
        RewritePart::All => apply_matcher(&rule.matcher, raw, &rule.replacement),
        RewritePart::Headers => {
            let end = head_end(raw);
            let head = apply_matcher(&rule.matcher, &raw[..end], &rule.replacement);
            let mut out = Vec::with_capacity(head.len() + raw.len() - end);
            out.extend_from_slice(&head);
            out.extend_from_slice(&raw[end..]);
            out
        }
        RewritePart::Body => {
            let end = head_end(raw);
            let body = apply_matcher(&rule.matcher, &raw[end..], &rule.replacement);
            let mut out = Vec::with_capacity(end + body.len());
            out.extend_from_slice(&raw[..end]);
            out.extend_from_slice(&body);
            out
        }
    }
}

fn apply_matcher(matcher: &Matcher, input: &[u8], replacement: &[u8]) -> Vec<u8> {
    match matcher {
        Matcher::Regex(regex) => regex.replace_all(input, replacement).into_owned(),
        Matcher::Literal(needle) => replace_literal(input, needle, replacement),
    }
}

fn replace_literal(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut pos = 0;
    while let Some(rel) = find_bytes(&haystack[pos..], needle) {
        out.extend_from_slice(&haystack[pos..pos + rel]);
        out.extend_from_slice(replacement);
        pos += rel + needle.len();
    }
    out.extend_from_slice(&haystack[pos..]);
    out
}

/// Offset just past the header terminator (`\r\n\r\n`), or end-of-message when
/// no terminator exists.
fn head_end(raw: &[u8]) -> usize {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
        .unwrap_or(raw.len())
}

/// Keep a rewritten response's `Content-Length` consistent when a rule changed
/// the body size. Existing `Content-Length` header lines are updated in place;
/// no header is added when the response had none.
fn normalize_content_length(raw: Vec<u8>, body_len: usize) -> Vec<u8> {
    let end = head_end(&raw);
    if end == raw.len() || !has_content_length(&raw[..end]) {
        return raw;
    }
    let new_len = body_len.to_string();
    let mut out = Vec::with_capacity(raw.len());
    let head = &raw[..end];
    let mut start = 0;
    while start < head.len() {
        let Some(rel) = find_bytes(&head[start..], b"\r\n") else {
            out.extend_from_slice(&head[start..]);
            break;
        };
        let line_end = start + rel;
        let line = &head[start..line_end];
        if start > 0 && starts_with_ignore_ascii_case(line, b"content-length:") {
            if let Some(colon) = line.iter().position(|&b| b == b':') {
                out.extend_from_slice(&line[..=colon]);
                out.extend_from_slice(b" ");
                out.extend_from_slice(new_len.as_bytes());
            } else {
                out.extend_from_slice(line);
            }
        } else {
            out.extend_from_slice(line);
        }
        out.extend_from_slice(b"\r\n");
        start = line_end + 2;
    }
    out.extend_from_slice(&raw[end..]);
    out
}

fn has_content_length(head: &[u8]) -> bool {
    let mut start = 0;
    while start < head.len() {
        let Some(rel) = find_bytes(&head[start..], b"\r\n") else {
            break;
        };
        let line_end = start + rel;
        if start > 0 && starts_with_ignore_ascii_case(&head[start..line_end], b"content-length:") {
            return true;
        }
        start = line_end + 2;
    }
    false
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vane_core::config::RewriteRule;

    fn rule(
        direction: RewriteDirection,
        part: RewritePart,
        pattern: &str,
        replacement: &str,
    ) -> RewriteRule {
        RewriteRule {
            direction,
            part,
            pattern: pattern.into(),
            replacement: replacement.into(),
            regex: true,
            enabled: true,
        }
    }

    fn runtime(rules: Vec<RewriteRule>) -> RewriteRuntime {
        RewriteRuntime::from_config(&RewriteConfig { rules })
            .unwrap()
            .unwrap()
    }

    #[test]
    fn literal_and_regex_replace_helpers_are_byte_safe() {
        assert_eq!(replace_literal(b"a.b.a", b"a", b"xy"), b"xy.b.xy");
        assert_eq!(replace_literal(b"abc", b"z", b"!"), b"abc");
        let re = Regex::new(r"(?m)^X: ([^\r\n]*)").unwrap();
        assert_eq!(
            apply_matcher(
                &Matcher::Regex(re),
                b"GET / HTTP/1.1\r\nX: one\r\nY: two\r\n\r\n",
                b"X: [$1]"
            ),
            b"GET / HTTP/1.1\r\nX: [one]\r\nY: two\r\n\r\n"
        );
    }

    #[test]
    fn validation_rejects_empty_and_bad_patterns_but_skips_disabled() {
        let mut cfg = RewriteConfig {
            rules: vec![rule(RewriteDirection::Request, RewritePart::All, "", "x")],
        };
        let err = RewriteRuntime::from_config(&cfg).err().unwrap();
        assert!(err.contains("rule #1") && err.contains("empty"), "{err}");

        cfg.rules = vec![rule(RewriteDirection::Request, RewritePart::All, "(", "x")];
        let err = RewriteRuntime::from_config(&cfg).err().unwrap();
        assert!(err.contains("invalid regex"), "{err}");

        cfg.rules[0].enabled = false;
        assert!(RewriteRuntime::from_config(&cfg).unwrap().is_none());
    }

    #[test]
    fn response_body_rewrite_updates_content_length_in_place() {
        let rt = runtime(vec![rule(
            RewriteDirection::Response,
            RewritePart::Body,
            "old",
            "a much longer body",
        )]);
        let response = Response::from_raw(
            Bytes::from_static(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX-Test: yes\r\n\r\nold"),
            vane_core::http::ResponseMeta::unmeasured(),
        );
        let out = rt.rewrite_response(&response);
        assert_eq!(out.body(), b"a much longer body");
        let expected_len = "a much longer body".len().to_string();
        assert_eq!(out.header("content-length"), Some(expected_len.as_str()));
        assert_eq!(out.header("x-test"), Some("yes"));
    }

    #[test]
    fn parts_are_scoped_to_headers_or_body() {
        let request = Request::from_raw(
            "http://t.test/".parse().unwrap(),
            Bytes::from_static(b"GET / HTTP/1.1\r\nX: hit\r\n\r\nhit"),
        );
        let head_only = runtime(vec![rule(
            RewriteDirection::Request,
            RewritePart::Headers,
            "hit",
            "H",
        )]);
        let out = head_only.rewrite_request(&request);
        assert_eq!(out.raw().as_ref(), b"GET / HTTP/1.1\r\nX: H\r\n\r\nhit");

        let body_only = runtime(vec![rule(
            RewriteDirection::Request,
            RewritePart::Body,
            "hit",
            "B",
        )]);
        let out = body_only.rewrite_request(&request);
        assert_eq!(out.raw().as_ref(), b"GET / HTTP/1.1\r\nX: hit\r\n\r\nB");
    }
}
