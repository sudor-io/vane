//! Nuclei expression helpers: `{{...}}` interpolation, template helper
//! functions, and the safe subset of Nuclei matcher DSL.

use std::collections::{BTreeMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use base64::Engine;
use regex::Regex;
use sha2::{Digest, Sha256};

use std::sync::atomic::{AtomicU64, Ordering};

static RAND_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Num(f64),
    Bool(bool),
}

impl Value {
    pub fn into_string(self) -> String {
        match self {
            Value::Str(s) => s,
            Value::Num(n) => {
                if n.fract() == 0.0 && n.is_finite() {
                    format!("{}", n as i64)
                } else {
                    format!("{n}")
                }
            }
            Value::Bool(b) => b.to_string(),
        }
    }

    fn as_str(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            Value::Num(n) => Value::Num(*n).into_string(),
            Value::Bool(b) => b.to_string(),
        }
    }

    fn truthy(&self) -> bool {
        match self {
            Value::Bool(b) => *b,
            Value::Str(s) => !s.is_empty(),
            Value::Num(n) => *n != 0.0,
        }
    }

    fn as_num(&self) -> Result<f64> {
        match self {
            Value::Num(n) => Ok(*n),
            Value::Str(s) => s
                .trim()
                .parse::<f64>()
                .with_context(|| format!("expected a number, got string '{s}'")),
            Value::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    And,
    Or,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
pub enum Expr {
    Str(String),
    Num(f64),
    Bool(bool),
    Var(String),
    Call(String, Vec<Expr>),
    Not(Box<Expr>),
    Binary(Op, Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Number(f64),
    Str(String),
    Bool(bool),
    LParen,
    RParen,
    Comma,
    Not,
    And,
    Or,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

fn lex(input: &str) -> Result<Vec<Token>> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                out.push(Token::LParen);
                i += 1;
            }
            ')' => {
                out.push(Token::RParen);
                i += 1;
            }
            ',' => {
                out.push(Token::Comma);
                i += 1;
            }
            '\'' | '"' => {
                let quote = ch;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let c = chars[i];
                    i += 1;
                    if c == quote {
                        closed = true;
                        break;
                    }
                    if c == '\\' && i < chars.len() {
                        let esc = chars[i];
                        i += 1;
                        match esc {
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            '\\' => s.push('\\'),
                            '\'' => s.push('\''),
                            '"' => s.push('"'),
                            other => {
                                s.push('\\');
                                s.push(other);
                            }
                        }
                    } else {
                        s.push(c);
                    }
                }
                if !closed {
                    bail!("unterminated string literal in expression '{input}'");
                }
                out.push(Token::Str(s));
            }
            '&' => {
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    out.push(Token::And);
                    i += 2;
                } else {
                    bail!("unexpected '&' in expression '{input}' (use &&)");
                }
            }
            '|' => {
                if i + 1 < chars.len() && chars[i + 1] == '|' {
                    out.push(Token::Or);
                    i += 2;
                } else {
                    bail!("unexpected '|' in expression '{input}' (use ||)");
                }
            }
            '=' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    out.push(Token::Eq);
                    i += 2;
                } else {
                    bail!("unexpected '=' in expression '{input}' (use ==)");
                }
            }
            '!' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    out.push(Token::Ne);
                    i += 2;
                } else {
                    out.push(Token::Not);
                    i += 1;
                }
            }
            '<' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    out.push(Token::Le);
                    i += 2;
                } else {
                    out.push(Token::Lt);
                    i += 1;
                }
            }
            '>' => {
                if i + 1 < chars.len() && chars[i + 1] == '=' {
                    out.push(Token::Ge);
                    i += 2;
                } else {
                    out.push(Token::Gt);
                    i += 1;
                }
            }
            c if c.is_ascii_digit() => {
                let start = i;
                let mut saw_dot = false;
                while i < chars.len()
                    && (chars[i].is_ascii_digit() || (chars[i] == '.' && !saw_dot))
                {
                    if chars[i] == '.' {
                        saw_dot = true;
                    }
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                out.push(Token::Number(
                    text.parse::<f64>()
                        .with_context(|| format!("invalid number '{text}'"))?,
                ));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '-'))
                {
                    i += 1;
                }
                let ident: String = chars[start..i].iter().collect();
                match ident.as_str() {
                    "true" => out.push(Token::Bool(true)),
                    "false" => out.push(Token::Bool(false)),
                    _ => out.push(Token::Ident(ident)),
                }
            }
            other => bail!("unexpected character '{other}' in expression '{input}'"),
        }
    }
    Ok(out)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    source: String,
}

impl Parser {
    fn new(source: &str) -> Result<Self> {
        Ok(Self {
            tokens: lex(source)?,
            pos: 0,
            source: source.to_string(),
        })
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &Token) -> Result<()> {
        match self.next() {
            Some(tok) if tok == *expected => Ok(()),
            other => bail!(
                "expected {:?} in expression '{}', got {:?}",
                expected,
                self.source,
                other
            ),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            let right = self.parse_and()?;
            left = Expr::Binary(Op::Or, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr> {
        let mut left = self.parse_cmp()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            let right = self.parse_cmp()?;
            left = Expr::Binary(Op::And, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_cmp(&mut self) -> Result<Expr> {
        let left = self.parse_unary()?;
        let op = match self.peek() {
            Some(Token::Eq) => Some(Op::Eq),
            Some(Token::Ne) => Some(Op::Ne),
            Some(Token::Lt) => Some(Op::Lt),
            Some(Token::Le) => Some(Op::Le),
            Some(Token::Gt) => Some(Op::Gt),
            Some(Token::Ge) => Some(Op::Ge),
            _ => None,
        };
        if let Some(op) = op {
            self.next();
            let right = self.parse_unary()?;
            Ok(Expr::Binary(op, Box::new(left), Box::new(right)))
        } else {
            Ok(left)
        }
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            let inner = self.parse_unary()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        match self.next() {
            Some(Token::Str(s)) => Ok(Expr::Str(s)),
            Some(Token::Number(n)) => Ok(Expr::Num(n)),
            Some(Token::Bool(b)) => Ok(Expr::Bool(b)),
            Some(Token::Ident(name)) => {
                if matches!(self.peek(), Some(Token::LParen)) {
                    self.next();
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Some(Token::RParen)) {
                        loop {
                            args.push(self.parse_expr()?);
                            match self.peek() {
                                Some(Token::Comma) => {
                                    self.next();
                                }
                                Some(Token::RParen) => break,
                                other => bail!(
                                    "expected ',' or ')' in call '{name}' (expression '{}'), got {:?}",
                                    self.source,
                                    other
                                ),
                            }
                        }
                    }
                    self.expect(&Token::RParen)?;
                    Ok(Expr::Call(name, args))
                } else {
                    Ok(Expr::Var(name))
                }
            }
            Some(Token::LParen) => {
                let inner = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                Ok(inner)
            }
            other => bail!(
                "unexpected token {:?} in expression '{}'",
                other,
                self.source
            ),
        }
    }

    fn ensure_end(&self) -> Result<()> {
        if self.pos != self.tokens.len() {
            bail!(
                "trailing tokens in expression '{}' near {:?}",
                self.source,
                self.tokens.get(self.pos)
            );
        }
        Ok(())
    }
}

pub fn parse_expression(source: &str) -> Result<Expr> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        bail!("empty expression");
    }
    let mut parser = Parser::new(trimmed)?;
    let expr = parser.parse_expr()?;
    parser.ensure_end()?;
    Ok(expr)
}

pub const SUPPORTED_FUNCTIONS: &[&str] = &[
    "rand_base",
    "randstr",
    "rand_int",
    "url_encode",
    "base64",
    "base64_decode",
    "sha256",
    "hex_encode",
    "to_lower",
    "to_upper",
    "trim",
    "replace",
    "concat",
    "len",
    "unix_time",
    "contains",
    "icontains",
    "contains_any",
    "contains_all",
    "starts_with",
    "ends_with",
    "equals",
    "regex",
    "to_number",
];

pub fn is_supported_function(name: &str) -> bool {
    SUPPORTED_FUNCTIONS
        .iter()
        .any(|f| f.eq_ignore_ascii_case(name))
}

/// Validate every identifier and function call in a parsed expression.
pub fn validate_expression(
    expr: &Expr,
    known_vars: &HashSet<String>,
    field_vars: &[&str],
) -> Result<()> {
    match expr {
        Expr::Str(_) | Expr::Num(_) | Expr::Bool(_) => Ok(()),
        Expr::Var(name) => {
            if known_vars.contains(name) || field_vars.contains(&name.as_str()) {
                Ok(())
            } else {
                bail!("unknown placeholder/variable '{{{name}}}'")
            }
        }
        Expr::Call(name, args) => {
            if !is_supported_function(name) {
                bail!("unsupported Nuclei helper function '{name}'");
            }
            for arg in args {
                validate_expression(arg, known_vars, field_vars)?;
            }
            Ok(())
        }
        Expr::Not(inner) => validate_expression(inner, known_vars, field_vars),
        Expr::Binary(_, left, right) => {
            validate_expression(left, known_vars, field_vars)?;
            validate_expression(right, known_vars, field_vars)
        }
    }
}

pub(crate) fn rand_string(len: usize, charset: &str) -> String {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const NUM: &[u8] = b"0123456789";
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let chars = match charset.to_ascii_lowercase().as_str() {
        "num" | "numeric" => NUM,
        "alpha" | "letters" => ALPHA,
        _ => ALNUM,
    };
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ RAND_SEQ
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut state = seed | 1;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let idx = ((state >> 33) as usize) % chars.len();
        out.push(chars[idx] as char);
    }
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn eval_expression(expr: &Expr, vars: &BTreeMap<String, Value>) -> Result<Value> {
    match expr {
        Expr::Str(s) => Ok(Value::Str(s.clone())),
        Expr::Num(n) => Ok(Value::Num(*n)),
        Expr::Bool(b) => Ok(Value::Bool(*b)),
        Expr::Var(name) => vars
            .get(name)
            .cloned()
            .with_context(|| format!("undefined variable '{name}'")),
        Expr::Not(inner) => Ok(Value::Bool(!eval_expression(inner, vars)?.truthy())),
        Expr::Binary(op, left, right) => match op {
            Op::And => {
                if !eval_expression(left, vars)?.truthy() {
                    Ok(Value::Bool(false))
                } else {
                    Ok(Value::Bool(eval_expression(right, vars)?.truthy()))
                }
            }
            Op::Or => {
                if eval_expression(left, vars)?.truthy() {
                    Ok(Value::Bool(true))
                } else {
                    Ok(Value::Bool(eval_expression(right, vars)?.truthy()))
                }
            }
            _ => {
                let l = eval_expression(left, vars)?;
                let r = eval_expression(right, vars)?;
                let result = match op {
                    Op::Eq => eq_values(&l, &r),
                    Op::Ne => !eq_values(&l, &r),
                    Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                        let ln = l.as_num()?;
                        let rn = r.as_num()?;
                        match op {
                            Op::Lt => ln < rn,
                            Op::Le => ln <= rn,
                            Op::Gt => ln > rn,
                            Op::Ge => ln >= rn,
                            _ => unreachable!(),
                        }
                    }
                    _ => unreachable!(),
                };
                Ok(Value::Bool(result))
            }
        },
        Expr::Call(name, args) => call_function(name, args, vars),
    }
}

fn eq_values(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Num(x), Value::Num(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Str(x), Value::Num(y)) | (Value::Num(y), Value::Str(x)) => {
            x.parse::<f64>().is_ok_and(|n| n == *y)
        }
        (Value::Bool(x), Value::Str(s)) | (Value::Str(s), Value::Bool(x)) => {
            s.eq_ignore_ascii_case(&x.to_string())
        }
        (Value::Bool(x), Value::Num(n)) | (Value::Num(n), Value::Bool(x)) => {
            (*x as u8 as f64) == *n
        }
    }
}

fn call_function(name: &str, args: &[Expr], vars: &BTreeMap<String, Value>) -> Result<Value> {
    let lowered = name.to_ascii_lowercase();
    if lowered == "rand_base" || lowered == "randstr" {
        let len = if args.is_empty() {
            8
        } else {
            eval_expression(&args[0], vars)?.as_num()? as usize
        };
        let charset = if args.len() > 1 {
            eval_expression(&args[1], vars)?.as_str()
        } else {
            String::new()
        };
        return Ok(Value::Str(rand_string(len, &charset)));
    }
    if lowered == "rand_int" {
        if args.len() != 2 {
            bail!("rand_int expects 2 arguments");
        }
        let lo = eval_expression(&args[0], vars)?.as_num()? as i64;
        let hi = eval_expression(&args[1], vars)?.as_num()? as i64;
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ RAND_SEQ.fetch_add(1, Ordering::Relaxed);
        let span = (hi - lo + 1).max(1) as u64;
        return Ok(Value::Num((lo + (seed % span) as i64) as f64));
    }
    if lowered == "unix_time" {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        return Ok(Value::Num(secs as f64));
    }
    let mut values = Vec::with_capacity(args.len());
    for arg in args {
        values.push(eval_expression(arg, vars)?);
    }
    let one = |idx: usize, func: &str| -> Result<&Value> {
        values
            .get(idx)
            .with_context(|| format!("{func} missing argument {}", idx + 1))
    };
    let text = |idx: usize, func: &str| -> Result<String> { Ok(one(idx, func)?.as_str()) };
    match lowered.as_str() {
        "url_encode" => Ok(Value::Str(percent_encode(&text(0, "url_encode")?))),
        "base64" => Ok(Value::Str(
            base64::engine::general_purpose::STANDARD.encode(text(0, "base64")?.as_bytes()),
        )),
        "base64_decode" => {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(text(0, "base64_decode")?.as_bytes())
                .context("base64_decode: invalid base64 input")?;
            Ok(Value::Str(String::from_utf8_lossy(&decoded).into_owned()))
        }
        "sha256" => {
            let digest = Sha256::digest(text(0, "sha256")?.as_bytes());
            let mut out = String::with_capacity(64);
            for b in digest {
                out.push_str(&format!("{b:02x}"));
            }
            Ok(Value::Str(out))
        }
        "hex_encode" => {
            let mut out = String::new();
            for b in text(0, "hex_encode")?.bytes() {
                out.push_str(&format!("{b:02x}"));
            }
            Ok(Value::Str(out))
        }
        "to_lower" => Ok(Value::Str(text(0, "to_lower")?.to_lowercase())),
        "to_upper" => Ok(Value::Str(text(0, "to_upper")?.to_uppercase())),
        "trim" => Ok(Value::Str(text(0, "trim")?.trim().to_string())),
        "len" => Ok(Value::Num(text(0, "len")?.len() as f64)),
        "replace" => {
            if values.len() != 3 {
                bail!("replace expects 3 arguments");
            }
            Ok(Value::Str(
                text(0, "replace")?.replace(&text(1, "replace")?, &text(2, "replace")?),
            ))
        }
        "concat" => {
            let mut out = String::new();
            for v in &values {
                out.push_str(&v.as_str());
            }
            Ok(Value::Str(out))
        }
        "contains" => {
            if values.len() != 2 {
                bail!("contains expects 2 arguments");
            }
            Ok(Value::Bool(
                text(0, "contains")?.contains(&text(1, "contains")?),
            ))
        }
        "icontains" => {
            if values.len() != 2 {
                bail!("icontains expects 2 arguments");
            }
            Ok(Value::Bool(
                text(0, "icontains")?
                    .to_lowercase()
                    .contains(&text(1, "icontains")?.to_lowercase()),
            ))
        }
        "contains_any" | "contains_all" => {
            if values.len() < 2 {
                bail!("{name} expects at least 2 arguments");
            }
            let haystack = text(0, name)?;
            let rest: Vec<String> = values[1..].iter().map(Value::as_str).collect();
            let ok = if lowered == "contains_any" {
                rest.iter().any(|needle| haystack.contains(needle))
            } else {
                rest.iter().all(|needle| haystack.contains(needle))
            };
            Ok(Value::Bool(ok))
        }
        "starts_with" => {
            if values.len() != 2 {
                bail!("starts_with expects 2 arguments");
            }
            Ok(Value::Bool(
                text(0, "starts_with")?.starts_with(&text(1, "starts_with")?),
            ))
        }
        "ends_with" => {
            if values.len() != 2 {
                bail!("ends_with expects 2 arguments");
            }
            Ok(Value::Bool(
                text(0, "ends_with")?.ends_with(&text(1, "ends_with")?),
            ))
        }
        "equals" => {
            if values.len() != 2 {
                bail!("equals expects 2 arguments");
            }
            Ok(Value::Bool(eq_values(&values[0], &values[1])))
        }
        "regex" => {
            if values.len() != 2 {
                bail!("regex expects 2 arguments");
            }
            let pattern = text(0, "regex")?;
            let input = text(1, "regex")?;
            let re = Regex::new(&pattern)
                .with_context(|| format!("regex(): invalid pattern '{pattern}'"))?;
            Ok(Value::Bool(re.is_match(&input)))
        }
        "to_number" => Ok(Value::Num(one(0, "to_number")?.as_num()?)),
        other => bail!("unsupported Nuclei helper function '{other}'"),
    }
}

/// Interpolate all `{{...}}` expressions in `text` using `vars` and helpers.
pub fn interpolate(text: &str, vars: &BTreeMap<String, String>) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            bail!("unterminated '{{{{' placeholder in '{text}'");
        };
        let expr_text = after[..end].trim();
        let expr = parse_expression(expr_text)
            .with_context(|| format!("parsing placeholder '{{{{{expr_text}}}}}'"))?;
        let value_map: BTreeMap<String, Value> = vars
            .iter()
            .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
            .collect();
        let value = eval_expression(&expr, &value_map)
            .with_context(|| format!("evaluating placeholder '{{{{{expr_text}}}}}'"))?;
        out.push_str(&value.into_string());
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Extract and validate every `{{...}}` placeholder in `text`.
pub fn validate_placeholders(text: &str, known_vars: &HashSet<String>) -> Result<()> {
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            bail!("unterminated '{{{{' placeholder");
        };
        let expr_text = after[..end].trim();
        let expr = parse_expression(expr_text)
            .with_context(|| format!("invalid placeholder '{{{{{expr_text}}}}}'"))?;
        validate_expression(&expr, known_vars, &[])
            .with_context(|| format!("placeholder '{{{{{expr_text}}}}}'"))?;
        rest = &after[end + 2..];
    }
    Ok(())
}

/// Compile a Nuclei matcher DSL expression (`status_code == 200 && contains(...)`).
pub fn compile_dsl(source: &str) -> Result<Expr> {
    parse_expression(source).with_context(|| format!("parsing DSL matcher '{source}'"))
}

pub fn eval_dsl(expr: &Expr, vars: &BTreeMap<String, Value>) -> Result<bool> {
    Ok(eval_expression(expr, vars)?.truthy())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn interpolation_handles_helpers_and_nested_vars() {
        let v = vars(&[
            ("BaseURL", "http://t.test:8080"),
            ("Hostname", "t.test:8080"),
            ("Username", "admin"),
        ]);
        assert_eq!(
            interpolate("{{BaseURL}}/login?u={{Username}}&h={{Hostname}}", &v).unwrap(),
            "http://t.test:8080/login?u=admin&h=t.test:8080"
        );
        assert_eq!(interpolate("{{to_upper('abc')}}", &v).unwrap(), "ABC");
        assert_eq!(
            interpolate("{{url_encode('a b/c')}}", &v).unwrap(),
            "a%20b%2Fc"
        );
        assert_eq!(interpolate("{{base64('hi')}}", &v).unwrap(), "aGk=");
        assert_eq!(interpolate("{{base64_decode('aGk=')}}", &v).unwrap(), "hi");
        assert_eq!(interpolate("{{concat('a', '-', 'b')}}", &v).unwrap(), "a-b");
        assert_eq!(interpolate("{{len('abcd')}}", &v).unwrap(), "4");
        assert_eq!(
            interpolate("{{sha256('hi')}}", &v).unwrap(),
            "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
        );
        assert_eq!(
            interpolate("{{replace('a-b-c', '-', '_')}}", &v).unwrap(),
            "a_b_c"
        );
        let rand = interpolate("{{rand_base(8)}}", &v).unwrap();
        assert_eq!(rand.len(), 8);
        let digits = interpolate("{{rand_int(100, 999)}}", &v).unwrap();
        assert_eq!(digits.len(), 3);
    }

    #[test]
    fn placeholder_validation_rejects_unknown_names_and_functions() {
        let known: HashSet<String> = ["BaseURL", "Hostname", "interactsh-url", "token"]
            .into_iter()
            .map(String::from)
            .collect();
        validate_placeholders("{{BaseURL}}/{{token}}/{{interactsh-url}}", &known).unwrap();
        validate_placeholders("{{to_lower(Hostname)}}", &known).unwrap();
        let err = validate_placeholders("{{UnknownVar}}", &known).unwrap_err();
        assert!(format!("{err:#}").contains("unknown placeholder"));
        let err = validate_placeholders("{{md5('x')}}", &known).unwrap_err();
        assert!(format!("{err:#}").contains("unsupported Nuclei helper"));
        assert!(validate_placeholders("{{unterminated", &known).is_err());
    }

    #[test]
    fn dsl_matcher_evaluates_operators_and_functions() {
        let map: BTreeMap<String, Value> = BTreeMap::from([
            ("status_code".into(), Value::Num(200.0)),
            ("content_length".into(), Value::Num(42.0)),
            (
                "body".into(),
                Value::Str("hello VANE_SQL_ERROR world".into()),
            ),
            ("header".into(), Value::Str("Server: nginx".into())),
            ("interactsh_protocol".into(), Value::Str("dns".into())),
        ]);
        let check = |src: &str| eval_dsl(&compile_dsl(src).unwrap(), &map).unwrap();
        assert!(check("status_code == 200"));
        assert!(check("status_code == 200 && contains(body, 'VANE_SQL')"));
        assert!(check("status_code == 500 || contains(body, 'SQL_ERROR')"));
        assert!(check("content_length > 40 && icontains(body, 'vane_sql')"));
        assert!(check("!contains(body, 'missing')"));
        assert!(check("regex('VANE_[A-Z_]+', body)"));
        assert!(check("contains(interactsh_protocol, 'dns')"));
        assert!(check("equals(to_lower('ABC'), 'abc')"));
        assert!(check("len(body) == 26"));
        assert!(check(
            "starts_with(header, 'Server') && ends_with(header, 'nginx')"
        ));
        assert!(!check("status_code == 404"));
        assert!(compile_dsl("status_code ==").is_err());
        let unknown = compile_dsl("unknown_func(1)").unwrap();
        assert!(validate_expression(&unknown, &HashSet::new(), &[]).is_err());
    }

    #[test]
    fn dsl_validation_checks_variables_and_fields() {
        let known: HashSet<String> = ["token"].into_iter().map(String::from).collect();
        let fields = ["status_code", "body", "content_length"];
        let expr = compile_dsl("status_code == 200 && contains(body, token)").unwrap();
        validate_expression(&expr, &known, &fields).unwrap();
        let bad = compile_dsl("status_code == 200 && contains(body, missing)").unwrap();
        assert!(validate_expression(&bad, &known, &fields).is_err());
    }
}
