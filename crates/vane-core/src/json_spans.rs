//! Span-tracking JSON walker.
//!
//! `serde_json` discards byte offsets, so insertion points cannot be built
//! from its tree. This walker parses JSON directly and reports every scalar
//! leaf (string, number, boolean, null) with its dotted path and its exact
//! byte range in the input — strings *including* their quotes, so a splice
//! can replace the whole literal. Nested objects, arrays, escaped strings,
//! and root-level arrays are all supported. Invalid JSON yields no leaves.

use std::ops::Range;

/// One scalar value inside a JSON document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    /// Dotted path: `user.name`, `items.0.id`, or `0` for a root array.
    pub path: String,
    /// Byte range of the literal (strings include their quotes).
    pub range: Range<usize>,
}

const MAX_DEPTH: usize = 32;
const MAX_LEAVES: usize = 512;

/// All scalar leaves of `input`, in document order. Empty when `input` is
/// not a single valid JSON value (surrounding whitespace allowed).
pub fn leaves(input: &[u8]) -> Vec<Leaf> {
    let mut p = Parser {
        b: input,
        i: 0,
        out: Vec::new(),
    };
    p.ws();
    if p.value("", 0).is_none() {
        return Vec::new();
    }
    p.ws();
    if p.i != input.len() {
        return Vec::new();
    }
    p.out
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    out: Vec<Leaf>,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn join(parent: &str, child: &str) -> String {
        if parent.is_empty() {
            child.to_string()
        } else {
            format!("{parent}.{child}")
        }
    }

    fn leaf(&mut self, path: &str, range: Range<usize>) {
        if self.out.len() < MAX_LEAVES {
            self.out.push(Leaf {
                path: if path.is_empty() {
                    "(root)".to_string()
                } else {
                    path.to_string()
                },
                range,
            });
        }
    }

    fn value(&mut self, path: &str, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        match self.peek()? {
            b'{' => self.object(path, depth),
            b'[' => self.array(path, depth),
            b'"' => {
                let start = self.i;
                self.string()?;
                self.leaf(path, start..self.i);
                Some(())
            }
            _ => {
                let start = self.i;
                self.scalar()?;
                self.leaf(path, start..self.i);
                Some(())
            }
        }
    }

    fn object(&mut self, path: &str, depth: usize) -> Option<()> {
        self.i += 1; // {
        self.ws();
        if self.peek()? == b'}' {
            self.i += 1;
            return Some(());
        }
        loop {
            self.ws();
            let kstart = self.i;
            self.string()?;
            let key: String = serde_json::from_slice(&self.b[kstart..self.i]).ok()?;
            self.ws();
            if self.peek()? != b':' {
                return None;
            }
            self.i += 1;
            self.ws();
            let child = Self::join(path, &key);
            self.value(&child, depth + 1)?;
            self.ws();
            match self.peek()? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self, path: &str, depth: usize) -> Option<()> {
        self.i += 1; // [
        self.ws();
        if self.peek()? == b']' {
            self.i += 1;
            return Some(());
        }
        let mut idx = 0usize;
        loop {
            self.ws();
            let child = Self::join(path, &idx.to_string());
            self.value(&child, depth + 1)?;
            idx += 1;
            self.ws();
            match self.peek()? {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    /// Consume a string literal (quotes included), validating escapes.
    fn string(&mut self) -> Option<()> {
        if self.peek()? != b'"' {
            return None;
        }
        self.i += 1;
        while self.i < self.b.len() {
            match self.b[self.i] {
                b'"' => {
                    self.i += 1;
                    return Some(());
                }
                b'\\' => {
                    let esc = *self.b.get(self.i + 1)?;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.i += 2,
                        b'u' => {
                            let hex = self.b.get(self.i + 2..self.i + 6)?;
                            if !hex.iter().all(u8::is_ascii_hexdigit) {
                                return None;
                            }
                            self.i += 6;
                        }
                        _ => return None,
                    }
                }
                c if c < 0x20 => return None,
                _ => self.i += 1,
            }
        }
        None
    }

    /// Number, `true`, `false`, or `null`.
    fn scalar(&mut self) -> Option<()> {
        let start = self.i;
        while self.i < self.b.len()
            && matches!(self.b[self.i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E' | b'a'..=b'z')
        {
            self.i += 1;
        }
        let tok = &self.b[start..self.i];
        match tok {
            b"true" | b"false" | b"null" => Some(()),
            _ if serde_json::from_slice::<serde_json::Number>(tok).is_ok() => Some(()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(s: &str) -> Vec<(String, String)> {
        leaves(s.as_bytes())
            .into_iter()
            .map(|l| (l.path, s[l.range].to_string()))
            .collect()
    }

    #[test]
    fn nested_objects_arrays_and_scalars() {
        let got =
            paths(r#"{"user":{"name":"a\"b","age":7,"admin":false},"tags":["x",null],"n":-1.5e3}"#);
        assert_eq!(
            got,
            vec![
                ("user.name".into(), r#""a\"b""#.into()),
                ("user.age".into(), "7".into()),
                ("user.admin".into(), "false".into()),
                ("tags.0".into(), r#""x""#.into()),
                ("tags.1".into(), "null".into()),
                ("n".into(), "-1.5e3".into()),
            ]
        );
    }

    #[test]
    fn same_key_at_different_depths_maps_to_the_right_span() {
        let got = paths(r#"{"a":{"id":1},"id":"top"}"#);
        assert_eq!(got[0], ("a.id".into(), "1".into()));
        assert_eq!(got[1], ("id".into(), r#""top""#.into()));
    }

    #[test]
    fn root_arrays_and_invalid_input() {
        assert_eq!(paths(r#"[1, "two"]"#).len(), 2);
        assert!(leaves(b"{\"a\":}").is_empty());
        assert!(leaves(b"not json").is_empty());
        assert!(leaves(b"{\"a\":1} trailing").is_empty());
    }
}
