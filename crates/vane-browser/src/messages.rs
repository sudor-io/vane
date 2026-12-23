//! Messages a page's `message` listeners would act on.
//!
//! Listeners usually look at a field that names the kind of message before
//! they use the others. The names and the values they are compared with are in
//! the source of the listener, so messages can be built that get past it.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

/// Stands for the payload in a shape.
const HOLE: &str = "\u{1}";
const MAX_SHAPES: usize = 10;
const MAX_FIELDS: usize = 16;

const NAME: &str = r"[A-Za-z_$][\w$]*";

static ALIAS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"({NAME})\s*=\s*(?:JSON\.parse\(\s*)?{NAME}(?:\.originalEvent)?\.data\b\s*(?:[^.\[\w]|$)"
    ))
    .unwrap()
});
static UNPACKED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\{([^{}]*)\}\s*=\s*(?:JSON\.parse\(\s*)?[\w$.]*\bdata\b").unwrap()
});
static CASE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"case\s*["']([^"'\n]{1,60})["']"#).unwrap());

/// Methods of strings and arrays, which are not fields of a message.
const BUILT_IN: &[&str] = &[
    "length",
    "indexOf",
    "split",
    "toString",
    "replace",
    "startsWith",
    "endsWith",
    "includes",
    "match",
    "trim",
    "slice",
    "substring",
    "substr",
    "forEach",
    "map",
    "filter",
    "then",
    "hasOwnProperty",
    "constructor",
    "charAt",
    "search",
    "toLowerCase",
    "toUpperCase",
    "concat",
    "join",
    "push",
    "test",
];

/// Fields of the message `source` reads, with the values each is compared to.
fn fields(source: &str) -> BTreeMap<String, Vec<String>> {
    let mut roots = vec!["data".to_string()];
    roots.extend(ALIAS.captures_iter(source).map(|m| m[1].to_string()));
    let mut names: Vec<String> = Vec::new();
    for root in roots {
        let read = format!(r"(?:^|[^\w$]){}\??\.({NAME})", regex::escape(&root));
        if let Ok(read) = Regex::new(&read) {
            names.extend(read.captures_iter(source).map(|m| m[1].to_string()));
        }
    }
    for list in UNPACKED.captures_iter(source) {
        names.extend(list[1].split(',').filter_map(|part| {
            let name = part.split([':', '=']).next()?.trim();
            let valid = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
            valid.then(|| name.to_string())
        }));
    }
    let mut out = BTreeMap::new();
    for name in names {
        if BUILT_IN.contains(&name.as_str()) || out.contains_key(&name) || out.len() == MAX_FIELDS {
            continue;
        }
        let word = regex::escape(&name);
        let mut values = Vec::new();
        for pattern in [
            format!(r#"(?:^|[^\w$]){word}\s*={{2,3}}\s*["']([^"'\n]{{1,60}})["']"#),
            format!(r#"["']([^"'\n]{{1,60}})["']\s*={{2,3}}\s*(?:[\w$]+\??\.)*{word}(?:[^\w$]|$)"#),
        ] {
            if let Ok(compared) = Regex::new(&pattern) {
                values.extend(compared.captures_iter(source).map(|m| m[1].to_string()));
            }
        }
        let switch = format!(r"switch\s*\(\s*(?:[\w$]+\??\.)*{word}\s*\)");
        if Regex::new(&switch).is_ok_and(|s| s.is_match(source)) {
            values.extend(CASE.captures_iter(source).map(|m| m[1].to_string()));
        }
        values.dedup();
        out.insert(name, values);
    }
    out
}

/// Messages for these listeners, with a mark where the payload goes.
pub fn shapes(listeners: &[&str]) -> Vec<Value> {
    let mut out = vec![Value::from(HOLE)];
    for source in listeners {
        let fields = fields(source);
        if fields.is_empty() {
            continue;
        }
        let as_text = source.contains("JSON.parse");
        // One message for each value of the fields that are compared.
        let kinds = fields.values().map(Vec::len).max().unwrap_or(0).max(1);
        for kind in 0..kinds {
            let message: Map<String, Value> = fields
                .iter()
                .map(|(name, values)| {
                    let value = values.get(kind).or(values.last());
                    (name.clone(), value.map_or(HOLE, |v| v).into())
                })
                .collect();
            let message = Value::Object(message);
            let shape = match as_text {
                // The payload is put in before this is written as text.
                true => Value::Array(vec!["json".into(), message]),
                false => message,
            };
            if !out.contains(&shape) {
                out.push(shape);
            }
        }
    }
    out.truncate(MAX_SHAPES);
    out
}

/// The message for a shape made by [`shapes`].
pub fn fill(shape: &Value, payload: &str) -> Value {
    match shape {
        Value::Array(parts) => match parts.get(1) {
            Some(message) => fill(message, payload).to_string().into(),
            None => Value::Null,
        },
        Value::Object(message) => message
            .iter()
            .map(|(name, value)| (name.clone(), fill(value, payload)))
            .collect::<Map<_, _>>()
            .into(),
        Value::String(text) if text == HOLE => payload.into(),
        other => other.clone(),
    }
}

/// Put `text` in place of every text inside `value`.
pub fn replace_texts(value: &mut Value, text: &str) {
    match value {
        Value::String(old) => *old = text.into(),
        Value::Array(items) => items.iter_mut().for_each(|v| replace_texts(v, text)),
        Value::Object(members) => members.values_mut().for_each(|v| replace_texts(v, text)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn messages(source: &str) -> Vec<Value> {
        shapes(&[source]).iter().map(|s| fill(s, "P")).collect()
    }

    #[test]
    fn messages_have_the_fields_the_listener_reads() {
        assert_eq!(messages("e => out.innerHTML = e.data"), [json!("P")]);
        assert_eq!(
            messages(r#"function(e){ if (e.data.type === "show") out.innerHTML = e.data.html }"#),
            [json!("P"), json!({"type": "show", "html": "P"})]
        );
        // As a build tool writes it, with two kinds of message.
        assert_eq!(
            messages(r#"e=>{const t=e.data;"a"===t.kind?x(t.body):"b"==t.kind&&y(t.body)}"#),
            [
                json!("P"),
                json!({"kind": "a", "body": "P"}),
                json!({"kind": "b", "body": "P"})
            ]
        );
        assert_eq!(
            messages(
                r#"({data}) => { const {op, text} = data; switch (op) { case 'say': f(text) } }"#
            ),
            [json!("P"), json!({"op": "say", "text": "P"})]
        );
        assert_eq!(
            messages("e => { let m = JSON.parse(e.data); go(m.url) }"),
            [json!("P"), json!("{\"url\":\"P\"}")]
        );
    }
}
