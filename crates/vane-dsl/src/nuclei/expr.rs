//! Nuclei expression helpers: `{{...}}` interpolation, template helper
//! functions, and the safe subset of Nuclei matcher DSL.

use std::collections::{BTreeMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use base64::Engine;
use regex::Regex;
use sha2::{Digest, Sha256};
// Sha512 is referenced by path in `call_function`.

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
    Add,
    Sub,
    Mul,
    Div,
    Mod,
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
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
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
            '+' => {
                out.push(Token::Plus);
                i += 1;
            }
            '-' => {
                out.push(Token::Minus);
                i += 1;
            }
            '*' => {
                out.push(Token::Star);
                i += 1;
            }
            '/' => {
                out.push(Token::Slash);
                i += 1;
            }
            '%' => {
                out.push(Token::Percent);
                i += 1;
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
        let left = self.parse_additive()?;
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
            let right = self.parse_additive()?;
            Ok(Expr::Binary(op, Box::new(left), Box::new(right)))
        } else {
            Ok(left)
        }
    }

    fn parse_additive(&mut self) -> Result<Expr> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek() {
                Some(Token::Plus) => Op::Add,
                Some(Token::Minus) => Op::Sub,
                _ => return Ok(left),
            };
            self.next();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
    }

    fn parse_multiplicative(&mut self) -> Result<Expr> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Some(Token::Star) => Op::Mul,
                Some(Token::Slash) => Op::Div,
                Some(Token::Percent) => Op::Mod,
                _ => return Ok(left),
            };
            self.next();
            let right = self.parse_unary()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right));
        }
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        if matches!(self.peek(), Some(Token::Minus)) {
            self.next();
            let inner = self.parse_unary()?;
            return Ok(Expr::Binary(
                Op::Sub,
                Box::new(Expr::Num(0.0)),
                Box::new(inner),
            ));
        }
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
    "tolower",
    "toupper",
    "md5",
    "sha1",
    "sha512",
    "mmh3",
    "hex_decode",
    "url_decode",
    "html_escape",
    "html_unescape",
    "repeat",
    "padding",
    "join",
    "rand_text_alpha",
    "rand_text_alphanumeric",
    "rand_text_numeric",
    "rand_char",
    "compare_versions",
    "to_string",
    "dec_to_hex",
    "hex_to_dec",
    "reverse",
    "remove_bad_chars",
    "base64_py",
    "randbase",
    "date_time",
    "trim_space",
    "trim_prefix",
    "trimprefix",
    "trim_suffix",
    "trimsuffix",
    "startswith",
    "endswith",
    "substr",
    "replace_regex",
    "urldecode",
    "urlencode",
    "hmac",
    "trim_left",
    "trim_right",
];

pub fn is_supported_function(name: &str) -> bool {
    SUPPORTED_FUNCTIONS
        .iter()
        .any(|f| f.eq_ignore_ascii_case(name))
}

/// Like [`validate_expression`], with a predicate deciding which bare
/// identifiers are acceptable response fields (header names, numbered
/// per-request fields, …).
pub fn validate_expression_with(
    expr: &Expr,
    known_vars: &HashSet<String>,
    is_field: &dyn Fn(&str) -> bool,
) -> Result<()> {
    match expr {
        Expr::Str(_) | Expr::Num(_) | Expr::Bool(_) => Ok(()),
        Expr::Var(name) => {
            if known_vars.contains(name) || is_field(name) {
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
                validate_expression_with(arg, known_vars, is_field)?;
            }
            Ok(())
        }
        Expr::Not(inner) => validate_expression_with(inner, known_vars, is_field),
        Expr::Binary(_, left, right) => {
            validate_expression_with(left, known_vars, is_field)?;
            validate_expression_with(right, known_vars, is_field)
        }
    }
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
            Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Mod => {
                let l = eval_expression(left, vars)?;
                let r = eval_expression(right, vars)?;
                if *op == Op::Add {
                    // Numbers add; anything involving a string concatenates.
                    return Ok(match (&l, &r) {
                        (Value::Num(a), Value::Num(b)) => Value::Num(a + b),
                        _ => Value::Str(format!("{}{}", l.as_str(), r.as_str())),
                    });
                }
                let (a, b) = (l.as_num()?, r.as_num()?);
                Ok(Value::Num(match op {
                    Op::Sub => a - b,
                    Op::Mul => a * b,
                    Op::Div => {
                        if b == 0.0 {
                            bail!("division by zero");
                        }
                        a / b
                    }
                    _ => {
                        if b == 0.0 {
                            bail!("modulo by zero");
                        }
                        a % b
                    }
                }))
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
    if lowered == "rand_base" || lowered == "randstr" || lowered == "randbase" {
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
    if matches!(
        lowered.as_str(),
        "rand_text_alpha" | "rand_text_alphanumeric" | "rand_text_numeric" | "rand_char"
    ) {
        let len = if args.is_empty() || lowered == "rand_char" {
            if lowered == "rand_char" {
                1
            } else {
                8
            }
        } else {
            eval_expression(&args[0], vars)?
                .as_num()?
                .clamp(0.0, 4096.0) as usize
        };
        let bad: String = match (lowered.as_str(), args.len()) {
            ("rand_char", n) if n >= 1 => eval_expression(&args[0], vars)?.as_str(),
            (_, n) if n >= 2 => eval_expression(&args[1], vars)?.as_str(),
            _ => String::new(),
        };
        let charset = match lowered.as_str() {
            "rand_text_alpha" => "alpha",
            "rand_text_numeric" => "num",
            _ => "alnum",
        };
        let mut out = String::with_capacity(len);
        let mut guard = 0;
        while out.len() < len && guard < len * 50 + 50 {
            guard += 1;
            for ch in rand_string(len, charset).chars() {
                if out.len() < len && !bad.contains(ch) {
                    out.push(ch);
                }
            }
        }
        return Ok(Value::Str(out));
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
        "url_encode" | "urlencode" => Ok(Value::Str(percent_encode(&text(0, "url_encode")?))),
        "urldecode" => Ok(Value::Str(percent_decode_str(&text(0, "urldecode")?))),
        "trim_space" => Ok(Value::Str(text(0, "trim_space")?.trim().to_string())),
        "trim_left" => {
            let cut = text(1, "trim_left")?;
            Ok(Value::Str(
                text(0, "trim_left")?
                    .trim_start_matches(|c| cut.contains(c))
                    .to_string(),
            ))
        }
        "trim_right" => {
            let cut = text(1, "trim_right")?;
            Ok(Value::Str(
                text(0, "trim_right")?
                    .trim_end_matches(|c| cut.contains(c))
                    .to_string(),
            ))
        }
        "trim_prefix" | "trimprefix" => {
            let t = text(0, "trim_prefix")?;
            let p = text(1, "trim_prefix")?;
            Ok(Value::Str(
                t.strip_prefix(p.as_str()).unwrap_or(&t).to_string(),
            ))
        }
        "trim_suffix" | "trimsuffix" => {
            let t = text(0, "trim_suffix")?;
            let p = text(1, "trim_suffix")?;
            Ok(Value::Str(
                t.strip_suffix(p.as_str()).unwrap_or(&t).to_string(),
            ))
        }
        "substr" => {
            let t: Vec<char> = text(0, "substr")?.chars().collect();
            let start = (one(1, "substr")?.as_num()?.max(0.0) as usize).min(t.len());
            let end = match values.get(2) {
                Some(v) => (v.as_num()?.max(0.0) as usize).clamp(start, t.len()),
                None => t.len(),
            };
            Ok(Value::Str(t[start..end].iter().collect()))
        }
        "replace_regex" => {
            let re =
                Regex::new(&text(1, "replace_regex")?).context("replace_regex: invalid pattern")?;
            Ok(Value::Str(
                re.replace_all(
                    &text(0, "replace_regex")?,
                    text(2, "replace_regex")?.as_str(),
                )
                .into_owned(),
            ))
        }
        "hmac" => {
            let algo = text(0, "hmac")?.to_ascii_lowercase();
            let data = text(1, "hmac")?;
            let key = text(2, "hmac")?;
            Ok(Value::Str(hmac_hex(
                &algo,
                key.as_bytes(),
                data.as_bytes(),
            )?))
        }
        "date_time" => {
            let fmt = text(0, "date_time")?;
            let secs = match values.get(1) {
                Some(v) => v.as_num()? as i64,
                None => SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
            };
            Ok(Value::Str(format_date_time(&fmt, secs)))
        }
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
        "to_lower" | "tolower" => Ok(Value::Str(text(0, "to_lower")?.to_lowercase())),
        "to_upper" | "toupper" => Ok(Value::Str(text(0, "to_upper")?.to_uppercase())),
        "md5" => Ok(Value::Str(vane_core::hashes::md5_hex(
            text(0, "md5")?.as_bytes(),
        ))),
        "sha1" => Ok(Value::Str(vane_core::hashes::sha1_hex(
            text(0, "sha1")?.as_bytes(),
        ))),
        "sha512" => {
            let digest = sha2::Sha512::digest(text(0, "sha512")?.as_bytes());
            Ok(Value::Str(
                digest.iter().map(|b| format!("{b:02x}")).collect(),
            ))
        }
        "mmh3" => Ok(Value::Str(
            vane_core::hashes::mmh3_32(text(0, "mmh3")?.as_bytes()).to_string(),
        )),
        "base64_py" => {
            // Python's base64.encodebytes: standard alphabet, 76-char lines,
            // trailing newline (the favicon-hash convention).
            let enc =
                base64::engine::general_purpose::STANDARD.encode(text(0, "base64_py")?.as_bytes());
            let mut out = String::with_capacity(enc.len() + enc.len() / 76 + 1);
            for (i, ch) in enc.chars().enumerate() {
                if i > 0 && i % 76 == 0 {
                    out.push('\n');
                }
                out.push(ch);
            }
            out.push('\n');
            Ok(Value::Str(out))
        }
        "hex_decode" => {
            let t = text(0, "hex_decode")?;
            let t = t.trim();
            if t.len() % 2 != 0 {
                bail!("hex_decode: odd-length input");
            }
            let mut bytes = Vec::with_capacity(t.len() / 2);
            for i in (0..t.len()).step_by(2) {
                bytes.push(
                    u8::from_str_radix(&t[i..i + 2], 16)
                        .with_context(|| format!("hex_decode: invalid hex '{t}'"))?,
                );
            }
            Ok(Value::Str(String::from_utf8_lossy(&bytes).into_owned()))
        }
        "url_decode" => Ok(Value::Str(percent_decode_str(&text(0, "url_decode")?))),
        "html_escape" => Ok(Value::Str(
            text(0, "html_escape")?
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&#39;"),
        )),
        "html_unescape" => Ok(Value::Str(
            text(0, "html_unescape")?
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&#x27;", "'")
                .replace("&amp;", "&"),
        )),
        "repeat" => {
            let n = one(1, "repeat")?.as_num()?.clamp(0.0, 100_000.0) as usize;
            Ok(Value::Str(text(0, "repeat")?.repeat(n)))
        }
        "padding" => {
            // padding(input, pad_char, length): right-pad to `length`.
            let mut s = text(0, "padding")?;
            let pad = text(1, "padding")?;
            let len = one(2, "padding")?.as_num()?.clamp(0.0, 100_000.0) as usize;
            let ch = pad.chars().next().unwrap_or(' ');
            while s.chars().count() < len {
                s.push(ch);
            }
            Ok(Value::Str(s))
        }
        "join" => {
            let sep = text(0, "join")?;
            let parts: Vec<String> = values.iter().skip(1).map(|v| v.as_str()).collect();
            Ok(Value::Str(parts.join(&sep)))
        }
        "reverse" => Ok(Value::Str(text(0, "reverse")?.chars().rev().collect())),
        "remove_bad_chars" => {
            let bad = text(1, "remove_bad_chars")?;
            Ok(Value::Str(
                text(0, "remove_bad_chars")?
                    .chars()
                    .filter(|c| !bad.contains(*c))
                    .collect(),
            ))
        }
        "to_string" => Ok(Value::Str(text(0, "to_string")?)),
        "dec_to_hex" => Ok(Value::Str(format!(
            "{:x}",
            one(0, "dec_to_hex")?.as_num()? as i64
        ))),
        "hex_to_dec" => {
            let t = text(0, "hex_to_dec")?;
            let t = t.trim().trim_start_matches("0x").trim_start_matches("0X");
            Ok(Value::Num(
                i64::from_str_radix(t, 16).with_context(|| format!("hex_to_dec: '{t}'"))? as f64,
            ))
        }
        "compare_versions" => {
            let version = text(0, "compare_versions")?;
            if values.len() < 2 {
                bail!("compare_versions expects a version and at least one constraint");
            }
            let mut ok = true;
            for c in values.iter().skip(1) {
                ok &= version_satisfies(&version, &c.as_str())?;
            }
            Ok(Value::Bool(ok))
        }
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
        "starts_with" | "startswith" => {
            if values.len() != 2 {
                bail!("starts_with expects 2 arguments");
            }
            Ok(Value::Bool(
                text(0, "starts_with")?.starts_with(&text(1, "starts_with")?),
            ))
        }
        "ends_with" | "endswith" => {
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

fn percent_decode_str(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// HMAC (RFC 2104) with SHA-1 or SHA-256, hex output.
fn hmac_hex(algo: &str, key: &[u8], data: &[u8]) -> Result<String> {
    fn hex_to_bytes(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap_or(0))
            .collect()
    }
    let hash = |input: &[u8]| -> Result<Vec<u8>> {
        Ok(match algo {
            "sha1" => hex_to_bytes(&vane_core::hashes::sha1_hex(input)),
            "sha256" => Sha256::digest(input).to_vec(),
            other => bail!("hmac: unsupported algorithm '{other}' (sha1, sha256)"),
        })
    };
    let mut k = if key.len() > 64 {
        hash(key)?
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    let ipad: Vec<u8> = k
        .iter()
        .map(|b| b ^ 0x36)
        .chain(data.iter().copied())
        .collect();
    let inner = hash(&ipad)?;
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).chain(inner).collect();
    Ok(hash(&opad)?.iter().map(|b| format!("{b:02x}")).collect())
}

/// Template `date_time` formatting (UTC): `%Y` year, `%M` month, `%D` day,
/// `%H` hour, `%m` minute, `%s` second.
fn format_date_time(fmt: &str, unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    fmt.replace("%Y", &format!("{year:04}"))
        .replace("%M", &format!("{month:02}"))
        .replace("%D", &format!("{day:02}"))
        .replace("%H", &format!("{:02}", secs / 3600))
        .replace("%m", &format!("{:02}", (secs % 3600) / 60))
        .replace("%s", &format!("{:02}", secs % 60))
}

/// Dotted version → numeric components (`v1.2.3-beta` → [1, 2, 3]).
fn version_parts(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+', '_', ' '])
        .next()
        .unwrap_or("")
        .split('.')
        .map(|p| {
            p.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .unwrap_or(0)
        })
        .collect()
}

fn cmp_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let (x, y) = (version_parts(a), version_parts(b));
    for i in 0..x.len().max(y.len()) {
        let o = x
            .get(i)
            .copied()
            .unwrap_or(0)
            .cmp(&y.get(i).copied().unwrap_or(0));
        if o != std::cmp::Ordering::Equal {
            return o;
        }
    }
    std::cmp::Ordering::Equal
}

/// Does `version` satisfy one constraint (`< 1.2.3`, `>=1.0`, `= 2`, `!= 3`,
/// or a bare version meaning equality)? Comma-separated constraints in one
/// string must all hold.
pub fn version_satisfies(version: &str, constraint: &str) -> Result<bool> {
    use std::cmp::Ordering::*;
    if version_parts(version).iter().all(|p| *p == 0) && !version.trim().starts_with('0') {
        return Ok(false); // no parsable version
    }
    for part in constraint.split(',') {
        let c = part.trim();
        if c.is_empty() {
            continue;
        }
        let (op, rest) = ["<=", ">=", "!=", "==", "<", ">", "=", "~>"]
            .iter()
            .find_map(|op| c.strip_prefix(op).map(|r| (*op, r)))
            .unwrap_or(("=", c));
        let ord = cmp_versions(version, rest);
        let ok = match op {
            "<" => ord == Less,
            "<=" => ord != Greater,
            ">" => ord == Greater,
            ">=" => ord != Less,
            "!=" => ord != Equal,
            "~>" => ord != Less,
            _ => ord == Equal,
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Resolve placeholders nested inside an expression (`md5({{num}})`)
/// innermost-first; each inner value is spliced in as a quoted string
/// literal so the outer expression stays well-formed.
fn resolve_nested(expr_text: &str, mut eval: impl FnMut(&str) -> Result<String>) -> Result<String> {
    let mut text = expr_text.to_string();
    let mut guard = 0;
    while let Some(start) = text.find("{{") {
        guard += 1;
        if guard > 32 {
            bail!("placeholder nesting too deep in '{expr_text}'");
        }
        let Some(rel_end) = text[start + 2..].find("}}") else {
            bail!("unterminated '{{{{' placeholder in '{expr_text}'");
        };
        let end = start + 2 + rel_end;
        // Innermost: the last `{{` before this `}}`.
        let inner_start = text[..end].rfind("{{").unwrap_or(start);
        let inner = text[inner_start + 2..end].trim().to_string();
        let value = eval(&inner)?;
        let quoted = format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""));
        text.replace_range(inner_start..end + 2, &quoted);
    }
    Ok(text)
}

/// Split `text` at its top-level `{{ … }}` placeholders, honouring nesting.
/// Returns literal and placeholder segments in order.
fn placeholder_segments(text: &str) -> Result<Vec<(bool, String)>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push((false, rest[..start].to_string()));
        let mut depth = 0usize;
        let mut i = start;
        let bytes = rest.as_bytes();
        let mut close = None;
        while i + 1 < bytes.len() {
            if &bytes[i..i + 2] == b"{{" {
                depth += 1;
                i += 2;
            } else if &bytes[i..i + 2] == b"}}" {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            } else {
                i += 1;
            }
        }
        let Some(close) = close else {
            bail!("unterminated '{{{{' placeholder in '{text}'");
        };
        out.push((true, rest[start + 2..close - 2].trim().to_string()));
        rest = &rest[close..];
    }
    out.push((false, rest.to_string()));
    Ok(out)
}

/// Interpolate all `{{...}}` expressions in `text` using `vars` and helpers.
pub fn interpolate(text: &str, vars: &BTreeMap<String, String>) -> Result<String> {
    if !text.contains("{{") {
        return Ok(text.to_string());
    }
    let value_map: BTreeMap<String, Value> = vars
        .iter()
        .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
        .collect();
    let eval_one = |expr_text: &str| -> Result<String> {
        let expr = parse_expression(expr_text)
            .with_context(|| format!("parsing placeholder '{{{{{expr_text}}}}}'"))?;
        Ok(eval_expression(&expr, &value_map)
            .with_context(|| format!("evaluating placeholder '{{{{{expr_text}}}}}'"))?
            .into_string())
    };
    let mut out = String::with_capacity(text.len());
    for (is_placeholder, segment) in placeholder_segments(text)? {
        if is_placeholder {
            let flat = resolve_nested(&segment, eval_one)?;
            out.push_str(&eval_one(&flat)?);
        } else {
            out.push_str(&segment);
        }
    }
    Ok(out)
}

/// Extract and validate every `{{...}}` placeholder in `text`.
pub fn validate_placeholders(text: &str, known_vars: &HashSet<String>) -> Result<()> {
    let check = |expr_text: &str| -> Result<String> {
        let expr = parse_expression(expr_text)
            .with_context(|| format!("invalid placeholder '{{{{{expr_text}}}}}'"))?;
        validate_expression(&expr, known_vars, &[])
            .with_context(|| format!("placeholder '{{{{{expr_text}}}}}'"))?;
        Ok(String::new())
    };
    for (is_placeholder, segment) in placeholder_segments(text)? {
        if is_placeholder {
            let flat = resolve_nested(&segment, check)?;
            check(&flat)?;
        }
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
        validate_placeholders("{{md5('x')}}", &known).unwrap();
        let err = validate_placeholders("{{aes_gcm('x')}}", &known).unwrap_err();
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

    #[test]
    fn arithmetic_concat_and_nested_placeholders() {
        let v = vars(&[("username", "admin"), ("password", "pw"), ("num", "7")]);
        assert_eq!(
            interpolate("{{base64(username + ':' + password)}}", &v).unwrap(),
            "YWRtaW46cHc="
        );
        assert_eq!(interpolate("{{to_number(num) * 6}}", &v).unwrap(), "42");
        assert_eq!(interpolate("{{10 - 3 * 2}}", &v).unwrap(), "4");
        assert_eq!(
            interpolate("{{md5({{num}})}}", &v).unwrap(),
            vane_core::hashes::md5_hex(b"7")
        );
        let known: HashSet<String> = ["num"].iter().map(|s| s.to_string()).collect();
        validate_placeholders("x {{md5({{num}})}} y", &known).unwrap();
        assert!(validate_placeholders("{{md5({{nope}})}}", &known).is_err());
    }

    #[test]
    fn new_helpers() {
        let v = vars(&[]);
        let run = |e: &str| interpolate(&format!("{{{{{e}}}}}"), &v).unwrap();
        assert_eq!(
            run("sha1('abc')"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(run("mmh3('hello')"), "613153351");
        assert_eq!(run("hex_decode('414243')"), "ABC");
        assert_eq!(run("repeat('ab', 3)"), "ababab");
        assert_eq!(run("substr('abcdef', 1, 3)"), "bc");
        assert_eq!(run("replace_regex('a1b22', '[0-9]+', '#')"), "a#b#");
        assert_eq!(run("trim_prefix('v1.2', 'v')"), "1.2");
        assert_eq!(run("len(rand_text_alpha(12))"), "12");
        assert_eq!(
            run("date_time('%Y-%M-%D %H:%m:%s', 1700000000)"),
            "2023-11-14 22:13:20"
        );
        // RFC 4231 test case 2.
        assert_eq!(
            run("hmac('sha256', 'what do ya want for nothing?', 'Jefe')"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            run("compare_versions('1.4.2', '< 2.0', '>= 1.4.2')"),
            "true"
        );
        assert_eq!(run("compare_versions('v2.0.1', '<2.0.0')"), "false");
    }
}
