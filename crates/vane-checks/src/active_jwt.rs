//! Signed login tokens (JWT) that can be forged.
//!
//! | Check | Forgery |
//! |---|---|
//! | `jwt.weak_hmac` | none needed: the signature is checked offline against common secrets |
//! | `jwt.none` | the token says it is not signed |
//! | `jwt.unverified` | changed claims with a wrong, missing, or empty signature |
//! | `jwt.sender_key` | the token names the key to check it with: a key inside the token, an empty file, or the public key used as a shared secret |
//!
//! A forgery counts only if it gets the page the genuine token gets, while a
//! wrongly signed token does not. Pages that answer everybody prove nothing.
//!
//! Tokens are taken from the address and headers of a request, from the
//! cookies the session adds to it, and from the answer that hands them out.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use regex::Regex;
use ring::{hmac, rand, rsa, signature};
use serde_json::{json, Value};

use vane_core::active::{ActiveCheck, ActiveCheckContext};
use vane_core::config::InsertionPointConfig;
use vane_core::http::{HttpExchange, Request};
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::task::CheckScope;
use vane_core::Phase;

use crate::active_checks::{b64_encode_json, jwt_parts};
use crate::diff::{payload_tokens, Baseline, Fingerprint};

pub const NONE_DEF: u32 = 2099457;
pub const WEAK_DEF: u32 = 2099459;
pub const UNVERIFIED_DEF: u32 = 9000304;
pub const SENDER_KEY_DEF: u32 = 9000439;

pub fn jwt_checks() -> Vec<Box<dyn ActiveCheck>> {
    vec![
        Box::new(WeakSecret::default()),
        Box::new(NoneAlgorithm::default()),
        Box::new(Unverified::default()),
        Box::new(SenderKey::default()),
    ]
}

type Fut<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Vec<Finding>> + Send + 'a>>;

// ---------------------------------------------------------- finding tokens

fn is_token(value: &str) -> bool {
    value.len() > 20
        && value.split('.').count() == 3
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && jwt_parts(value).is_some_and(|(header, _)| header.get("alg").is_some())
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Place {
    Cookie(String),
    /// Written out in the request: a parameter or a header.
    Text,
}

/// A request, and the token it is sent with.
struct Carrier {
    base: Request,
    token: String,
    place: Place,
    /// Pages with the same key probably share the code that reads the token.
    key: String,
}

impl Carrier {
    fn with(&self, token: &str) -> Request {
        match &self.place {
            Place::Cookie(name) => {
                let cfg = InsertionPointConfig {
                    kinds: vec!["param_cookie".into()],
                    skip_parameters: vec![],
                    ..Default::default()
                };
                vane_core::session_cookie_points(&self.base, name, &self.token, &cfg)
                    .first()
                    .map_or_else(
                        || self.base.clone(),
                        |point| point.build_request(&self.base, token.as_bytes()),
                    )
            }
            Place::Text => {
                let raw = String::from_utf8_lossy(self.base.raw()).replace(&self.token, token);
                self.base.with_raw(Bytes::from(raw.into_bytes()))
            }
        }
    }
}

fn with_header(request: &Request, line: &str) -> Request {
    let raw = request.raw();
    let at = request.parsed().head.end.saturating_sub(2).min(raw.len());
    let raw = [&raw[..at], line.as_bytes(), b"\r\n", &raw[at..]].concat();
    request.with_raw(Bytes::from(raw))
}

fn bearer(value: &str) -> &str {
    match value.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => token.trim(),
        _ => value.trim(),
    }
}

fn carriers(ctx: &ActiveCheckContext<'_>) -> Vec<Carrier> {
    let request = &ctx.exchange.request;
    let path = request.url.path().to_string();
    let mut found: Vec<Carrier> = Vec::new();
    let mut add = |base: &Request, token: &str, place: Place, key: String| {
        let known = |c: &Carrier| c.token == token && c.place == place && c.base == *base;
        if is_token(token) && !found.iter().any(known) {
            found.push(Carrier {
                base: base.clone(),
                token: token.to_string(),
                place,
                key,
            });
        }
    };
    for (_, value) in request.query_pairs() {
        add(request, &value, Place::Text, format!("address {path}"));
    }
    if let Some(value) = request.header("authorization") {
        add(request, bearer(value), Place::Text, "authorization".into());
    }
    let own = request.cookies();
    let own = own.iter().map(|(n, v)| (n.to_string(), v.to_string()));
    // The session's cookies are added when a request is sent.
    for (name, value) in own.chain(ctx.http.cookies_for(&request.url)) {
        let key = format!("cookie {name}");
        add(request, &value, Place::Cookie(name), key);
    }
    let Some(response) = &ctx.exchange.response else {
        return found;
    };
    // An answer that hands out a token: the same page probably reads it,
    // though not where the address asks for a new one (`?fetch=true`).
    let mut bases = vec![request.clone()];
    if request.parsed().method.eq_ignore_ascii_case("GET") && request.url.query().is_some() {
        let mut url = request.url.clone();
        url.set_query(None);
        bases.push(Request::get(url));
    }
    for base in &bases {
        for cookie in response.headers_all("set-cookie") {
            let pair = cookie.split(';').next().unwrap_or("");
            if let Some((name, value)) = pair.split_once('=') {
                let place = Place::Cookie(name.trim().to_string());
                add(base, value.trim(), place, format!("page {path}"));
            }
        }
        if let Some(value) = response.header("authorization") {
            let base = with_header(base, &format!("Authorization: {}", value.trim()));
            add(&base, bearer(value), Place::Text, format!("page {path}"));
        }
    }
    found
}

/// How often tokens of one key are tested. A session cookie goes to every
/// page of a site, and one page that depends on it is enough.
#[derive(Default)]
struct Budget(Mutex<HashMap<String, (u32, bool)>>);

const TRIES: u32 = 12;

impl Budget {
    fn take(&self, key: &str) -> bool {
        let mut seen = self.0.lock().expect("token budget poisoned");
        let (tries, settled) = seen.entry(key.to_string()).or_default();
        *tries += 1;
        !*settled && *tries <= TRIES
    }

    fn settle(&self, key: &str) {
        let mut seen = self.0.lock().expect("token budget poisoned");
        seen.entry(key.to_string()).or_default().1 = true;
    }
}

// --------------------------------------------------------- judging forgeries

struct Forgery {
    token: String,
    what: String,
}

fn forgery(what: impl Into<String>, token: String) -> Forgery {
    Forgery {
        token,
        what: what.into(),
    }
}

enum Verdict {
    /// The page does not depend on the token.
    NoMatter,
    Refused,
    Accepted(String, Vec<HttpExchange>),
}

/// Send the forgeries until one is accepted. `control` has to be refused.
async fn judge(
    ctx: &ActiveCheckContext<'_>,
    carrier: &Carrier,
    control: &str,
    forgeries: Vec<Forgery>,
) -> Option<Verdict> {
    let genuine = carrier.with(&carrier.token);
    let first = ctx.http.send(genuine.clone()).await.ok()?;
    if !(200..300).contains(&first.status()) {
        return Some(Verdict::NoMatter);
    }
    let control_request = carrier.with(control);
    let refused = ctx.http.send(control_request.clone()).await.ok()?;
    let second = ctx.http.send(genuine.clone()).await.ok()?;
    let samples = [Fingerprint::of(&first), Fingerprint::of(&second)];
    let Some(own) = Baseline::from_samples(&samples) else {
        return Some(Verdict::NoMatter);
    };
    // A page may show the token itself.
    let same = |response: &vane_core::http::Response, token: &str| {
        let shown = payload_tokens([carrier.token.as_str(), token]);
        own.equivalent(&Fingerprint::of(response), &own.ignore_with(&shown))
    };
    if same(&refused, control) {
        return Some(Verdict::NoMatter);
    }
    for forged in forgeries {
        let request = carrier.with(&forged.token);
        let Ok(response) = ctx.http.send(request.clone()).await else {
            continue;
        };
        if !same(&response, &forged.token) {
            continue;
        }
        // Once more, in the same order: the session may have changed.
        let again = ctx.http.send(control_request.clone()).await.ok()?;
        let repeated = ctx.http.send(request.clone()).await.ok()?;
        if same(&again, control) || !same(&repeated, &forged.token) {
            continue;
        }
        return Some(Verdict::Accepted(
            forged.what,
            vec![
                HttpExchange::observed(genuine, first),
                HttpExchange::observed(request, response),
                HttpExchange::observed(control_request, refused),
            ],
        ));
    }
    Some(Verdict::Refused)
}

/// The claims with one more, so that no old signature fits.
fn altered(payload: &Value) -> Option<Value> {
    let mut payload = payload.clone();
    payload
        .as_object_mut()?
        .insert("vane_probe".into(), json!("unverified"));
    Some(payload)
}

fn wrongly_signed(header: &Value, payload: &Value) -> String {
    let signature = URL_SAFE_NO_PAD.encode(b"vane-invalid-signature");
    format!(
        "{}.{}.{signature}",
        b64_encode_json(header),
        b64_encode_json(payload)
    )
}

/// Test every token of an exchange and report the first accepted forgery.
async fn test(
    ctx: &ActiveCheckContext<'_>,
    budget: &Budget,
    def: u32,
    advice: &str,
    build: impl Fn(&Value, &Value) -> (String, Vec<Forgery>) + Send + Sync,
) -> Vec<Finding> {
    for carrier in carriers(ctx) {
        let Some((header, payload)) = jwt_parts(&carrier.token) else {
            continue;
        };
        let Some(payload) = altered(&payload) else {
            continue;
        };
        let unsigned = header["alg"]
            .as_str()
            .is_none_or(|alg| alg.eq_ignore_ascii_case("none"));
        if unsigned || !budget.take(&carrier.key) {
            continue;
        }
        let (control, forgeries) = build(&header, &payload);
        if forgeries.is_empty() {
            continue;
        }
        match judge(ctx, &carrier, &control, forgeries).await {
            None | Some(Verdict::NoMatter) => {}
            Some(Verdict::Refused) => budget.settle(&carrier.key),
            Some(Verdict::Accepted(what, evidence)) => {
                budget.settle(&carrier.key);
                let mut f = ctx.finding(
                    def,
                    format!("{what} It got the same page as the genuine token, and a token that is not valid did not. {advice}"),
                    Confidence::Firm,
                );
                f.severity = Severity::High;
                f.parameter = match &carrier.place {
                    Place::Cookie(name) => Some(name.clone()),
                    Place::Text => None,
                };
                f.evidence = evidence;
                return vec![f];
            }
        }
    }
    vec![]
}

macro_rules! check {
    ($type:ty, $id:literal, $def:expr, |$self:ident, $ctx:ident| $run:expr) => {
        impl ActiveCheck for $type {
            fn id(&self) -> &str {
                $id
            }
            fn phase(&self) -> Phase {
                Phase::A1
            }
            fn scope(&self) -> CheckScope {
                CheckScope::Request
            }
            fn issue_def_id(&self) -> u32 {
                $def
            }
            fn run<'a>(&'a $self, $ctx: &'a ActiveCheckContext<'a>) -> Fut<'a> {
                Box::pin(async move { $run })
            }
        }
    };
}

// ---------------------------------------------------------------- the checks

#[derive(Default)]
struct NoneAlgorithm(Budget);

check!(NoneAlgorithm, "jwt.none", NONE_DEF, |self, ctx| {
    test(
    ctx,
    &self.0,
    NONE_DEF,
    "Anyone can write a token with claims of their choice.",
    |header: &Value, payload: &Value| {
        let forged = ["none", "None", "NONE", "nOnE"].map(|alg| {
            let mut unsigned = header.clone();
            unsigned["alg"] = json!(alg);
            forgery(
                format!("A token with changed claims and alg={alg}, which means \"not signed\", was accepted."),
                format!("{}.{}.", b64_encode_json(&unsigned), b64_encode_json(payload)),
            )
        });
        // An application that checks no signature at all is reported as that.
        (wrongly_signed(header, payload), forged.into())
    }
)
.await
});

#[derive(Default)]
struct Unverified(Budget);

check!(Unverified, "jwt.unverified", UNVERIFIED_DEF, |self, ctx| {
    test(
        ctx,
        &self.0,
        UNVERIFIED_DEF,
        "Anyone can write a token with claims of their choice.",
        |header: &Value, payload: &Value| {
            let unsigned = format!("{}.{}.", b64_encode_json(header), b64_encode_json(payload));
            let forged = vec![
                forgery(
                    "A JWT with changed claims and an invalid signature was accepted.",
                    wrongly_signed(header, payload),
                ),
                forgery(
                    "A JWT with changed claims and an empty signature was accepted.",
                    unsigned,
                ),
                forgery(
                    "A JWT in which all three parts are empty was accepted.",
                    "..".into(),
                ),
            ];
            ("vane.vane.vane".to_string(), forged)
        },
    )
    .await
});

#[derive(Default)]
struct SenderKey {
    budget: Budget,
    /// Public keys a site publishes, as PEM text, by origin.
    published: futures::lock::Mutex<HashMap<String, Vec<String>>>,
}

check!(SenderKey, "jwt.sender_key", SENDER_KEY_DEF, |self, ctx| {
    let asymmetric = |header: &Value| {
        header["alg"]
            .as_str()
            .is_some_and(|a| a.starts_with(['R', 'P']))
    };
    let used = carriers(ctx)
        .iter()
        .any(|c| jwt_parts(&c.token).is_some_and(|(h, _)| asymmetric(&h)));
    let published = match used {
        true => self.published_keys(ctx).await,
        false => Vec::new(),
    };
    test(
    ctx,
    &self.budget,
    SENDER_KEY_DEF,
    "Whoever sends the token decides how it is checked, so anyone can write a valid one.",
    |header: &Value, payload: &Value| {
        let mut forged = Vec::new();
        forged.extend(with_own_key(header, payload).map(|token| {
            forgery("A token signed with a key made up for this test was accepted, because the token itself contains the matching public key (header \"jwk\").", token)
        }));
        for key in [&b""[..], &b"\0"[..]] {
            let mut named = header.clone();
            named["alg"] = json!("HS256");
            named["kid"] = json!("../../../../../../../../dev/null");
            forged.push(forgery(
                "A token signed with an empty key was accepted, because its header \"kid\" names an empty file (/dev/null) as the key.",
                signed(&named, payload, key),
            ));
        }
        if asymmetric(header) {
            for pem in &published {
                for key in [pem.as_str(), pem.trim_end()] {
                    let mut shared = header.clone();
                    shared["alg"] = json!("HS256");
                    forged.push(forgery(
                        "A token signed with the site's public key as if it were a shared secret (alg=HS256) was accepted.",
                        signed(&shared, payload, key.as_bytes()),
                    ));
                }
            }
        }
        (wrongly_signed(header, payload), forged)
    }
)
.await
});

impl SenderKey {
    async fn published_keys(&self, ctx: &ActiveCheckContext<'_>) -> Vec<String> {
        let url = &ctx.exchange.request.url;
        let origin = url.origin().ascii_serialization();
        let mut published = self.published.lock().await;
        if let Some(known) = published.get(&origin) {
            return known.clone();
        }
        let read = async |at: url::Url| -> Option<Value> {
            let response = ctx.http.send(Request::get(at)).await.ok()?;
            serde_json::from_slice(response.body()).ok()
        };
        let mut places = vec!["/.well-known/jwks.json".to_string(), "/jwks.json".into()];
        if let Ok(at) = url.join("/.well-known/openid-configuration") {
            let named = read(at).await;
            places.extend(named.and_then(|v| v["jwks_uri"].as_str().map(String::from)));
        }
        let mut keys = Vec::new();
        for place in places {
            let Some(at) = url.join(&place).ok().filter(|u| u.origin() == url.origin()) else {
                continue;
            };
            keys = read(at).await.map(|set| pem_keys(&set)).unwrap_or_default();
            if !keys.is_empty() {
                break;
            }
        }
        published.insert(origin, keys.clone());
        keys
    }
}

const SECRETS: &[&str] = &[
    "",
    "secret",
    "password",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "changeme",
    "change-me",
    "changeit",
    "change_this_secret",
    "jwtsecret",
    "jwt-secret",
    "jwt_secret",
    "JWT_SECRET",
    "jwt",
    "jwtkey",
    "jwt_secret_key",
    "jwt-secret-key",
    "your-256-bit-secret",
    "your-384-bit-secret",
    "your-512-bit-secret",
    "your-secret-key",
    "your_secret_key",
    "your-secret",
    "your_jwt_secret",
    "your-jwt-secret",
    "supersecret",
    "super-secret",
    "super_secret",
    "supersecretkey",
    "super-secret-key",
    "secretkey",
    "secret-key",
    "secret_key",
    "SECRET_KEY",
    "mysecret",
    "my-secret",
    "my_secret",
    "mysecretkey",
    "my-secret-key",
    "my_secret_key",
    "topsecret",
    "top-secret",
    "secret123",
    "secret1",
    "secret!",
    "shhhhh",
    "shhhhhared-secret",
    "keyboard cat",
    "admin",
    "admin123",
    "root",
    "user",
    "guest",
    "token",
    "key",
    "private",
    "privatekey",
    "development",
    "dev",
    "production",
    "staging",
    "default",
    "test",
    "test123",
    "testing",
    "demo",
    "example",
    "example_key",
    "sample",
    "random",
    "null",
    "undefined",
    "none",
    "hello",
    "qwerty",
    "letmein",
    "welcome",
    "abc123",
    "passw0rd",
    "Password1",
    "iloveyou",
    "HS256",
];

fn hmac_kind(alg: &str) -> Option<hmac::Algorithm> {
    Some(match alg {
        "HS256" => hmac::HMAC_SHA256,
        "HS384" => hmac::HMAC_SHA384,
        "HS512" => hmac::HMAC_SHA512,
        _ => return None,
    })
}

/// The common secret `token` is signed with.
fn weak_secret(token: &str) -> Option<&'static str> {
    let (header, _) = jwt_parts(token)?;
    let kind = hmac_kind(header["alg"].as_str()?)?;
    let (content, signature) = token.rsplit_once('.')?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature.trim_end_matches('='))
        .ok()?;
    SECRETS.iter().copied().find(|secret| {
        let key = hmac::Key::new(kind, secret.as_bytes());
        hmac::verify(&key, content.as_bytes(), &signature).is_ok()
    })
}

#[derive(Default)]
struct WeakSecret {
    seen: Mutex<HashSet<String>>,
}

check!(WeakSecret, "jwt.weak_hmac", WEAK_DEF, |self, ctx| {
    static IN_BODY: OnceLock<Regex> = OnceLock::new();
    let in_body = IN_BODY
        .get_or_init(|| Regex::new(r"\beyJ[\w-]+\.eyJ[\w-]+\.[\w-]{40,}").expect("static pattern"));
    let mut tokens: Vec<(String, bool)> =
        carriers(ctx).into_iter().map(|c| (c.token, true)).collect();
    if let Some(response) = &ctx.exchange.response {
        let body = String::from_utf8_lossy(response.body());
        let shown = in_body.find_iter(&body).take(5);
        tokens.extend(shown.map(|m| (m.as_str().to_string(), false)));
    }
    let mut findings = Vec::new();
    for (token, in_use) in tokens {
        if !self
            .seen
            .lock()
            .expect("token set poisoned")
            .insert(token.clone())
        {
            continue;
        }
        let Some(secret) = weak_secret(&token) else {
            continue;
        };
        // The sample token of the standard's own guides, shown in some page.
        if !in_use && secret.starts_with("your-") {
            continue;
        }
        let named = match secret {
            "" => "an empty secret".to_string(),
            secret => format!("the weak secret '{secret}'"),
        };
        let place = if in_use { "used by" } else { "returned by" };
        let mut f = ctx.finding(
            WEAK_DEF,
            format!("A JWT {place} this page is signed with {named}. Whoever guesses it can write valid tokens with any claims."),
            if in_use { Confidence::Certain } else { Confidence::Firm },
        );
        f.severity = Severity::High;
        f.evidence = vec![ctx.exchange.clone()];
        findings.push(f);
    }
    findings
});

// ------------------------------------------------------- keys and signatures

fn signed(header: &Value, payload: &Value, key: &[u8]) -> String {
    let content = format!("{}.{}", b64_encode_json(header), b64_encode_json(payload));
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), content.as_bytes());
    format!("{content}.{}", URL_SAFE_NO_PAD.encode(tag))
}

/// Made for these probes and known to everybody: it protects nothing. An
/// application that accepts it accepts any key.
const PROBE_KEY: &[u8] = include_bytes!("jwt_probe_key.der");

fn with_own_key(header: &Value, payload: &Value) -> Option<String> {
    let pair = rsa::KeyPair::from_der(PROBE_KEY).ok()?;
    let public = rsa::PublicKeyComponents::<Vec<u8>>::from(pair.public());
    let mut header = header.clone();
    let kid = json!("vane-probe");
    header["alg"] = json!("RS256");
    header["kid"] = kid.clone();
    header["jwk"] = json!({
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
        "n": URL_SAFE_NO_PAD.encode(&public.n), "e": URL_SAFE_NO_PAD.encode(&public.e),
    });
    let content = format!("{}.{}", b64_encode_json(&header), b64_encode_json(payload));
    let mut out = vec![0; pair.public().modulus_len()];
    pair.sign(
        &signature::RSA_PKCS1_SHA256,
        &rand::SystemRandom::new(),
        content.as_bytes(),
        &mut out,
    )
    .ok()?;
    Some(format!("{content}.{}", URL_SAFE_NO_PAD.encode(out)))
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        short @ 0..=127 => out.push(short as u8),
        long => {
            let bytes = long.to_be_bytes();
            let bytes = &bytes[bytes.iter().take_while(|b| **b == 0).count()..];
            out.push(0x80 | bytes.len() as u8);
            out.extend(bytes);
        }
    }
    out.extend(content);
    out
}

fn der_number(value: &[u8]) -> Vec<u8> {
    let value = &value[value.iter().take_while(|b| **b == 0).count()..];
    let sign = value.first().is_none_or(|b| b & 0x80 != 0);
    der(2, &[if sign { &[0][..] } else { &[] }, value].concat())
}

/// The RSA keys of a published key set, as the PEM text servers keep.
fn pem_keys(set: &Value) -> Vec<String> {
    let number = |key: &Value, name: &str| {
        let text = key[name].as_str()?.trim_end_matches('=');
        URL_SAFE_NO_PAD.decode(text).ok()
    };
    let mut out = Vec::new();
    for key in set["keys"].as_array().into_iter().flatten().take(2) {
        let (Some(n), Some(e)) = (number(key, "n"), number(key, "e")) else {
            continue;
        };
        let numbers = der(0x30, &[der_number(&n), der_number(&e)].concat());
        // rsaEncryption, no parameters
        let kind = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
        let bits = der(3, &[&[0], &numbers[..]].concat());
        let text = STANDARD.encode(der(0x30, &[&kind[..], &bits].concat()));
        let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
        for line in text.as_bytes().chunks(64) {
            pem.push_str(&String::from_utf8_lossy(line));
            pem.push('\n');
        }
        pem.push_str("-----END PUBLIC KEY-----\n");
        out.push(pem);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_secrets_are_recognised_for_every_hmac() {
        let payload = json!({"sub": "ada"});
        for (alg, kind) in [
            ("HS256", hmac::HMAC_SHA256),
            ("HS384", hmac::HMAC_SHA384),
            ("HS512", hmac::HMAC_SHA512),
        ] {
            let token = |secret: &str| {
                let content = format!(
                    "{}.{}",
                    b64_encode_json(&json!({ "alg": alg })),
                    b64_encode_json(&payload)
                );
                let tag = hmac::sign(&hmac::Key::new(kind, secret.as_bytes()), content.as_bytes());
                format!("{content}.{}", URL_SAFE_NO_PAD.encode(tag))
            };
            assert_eq!(weak_secret(&token("secret")), Some("secret"));
            assert_eq!(weak_secret(&token("")), Some(""));
            assert_eq!(weak_secret(&token("k3-Vq0_long_and_random")), None);
        }
    }

    #[test]
    fn a_token_brings_the_key_it_is_signed_with() {
        let token = with_own_key(&json!({"alg": "RS256"}), &json!({"sub": "ada"})).unwrap();
        let (header, _) = jwt_parts(&token).unwrap();
        let number = |name: &str| {
            let text = header["jwk"][name].as_str().unwrap();
            URL_SAFE_NO_PAD.decode(text).unwrap()
        };
        let public = rsa::PublicKeyComponents {
            n: number("n"),
            e: number("e"),
        };
        let (content, tag) = token.rsplit_once('.').unwrap();
        let tag = URL_SAFE_NO_PAD.decode(tag).unwrap();
        public
            .verify(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                content.as_bytes(),
                &tag,
            )
            .unwrap();
    }

    #[test]
    fn published_keys_become_the_usual_text() {
        // Two numbers small enough to compare by hand.
        let set = json!({"keys": [{"kty": "RSA", "n": "gAE", "e": "AQAB"}, {"kty": "EC"}]});
        let pem = pem_keys(&set);
        assert_eq!(pem.len(), 1);
        let text: String = pem[0].lines().filter(|l| !l.starts_with('-')).collect();
        assert_eq!(
            STANDARD.decode(text).unwrap(),
            b"\x30\x1e\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\
              \x03\x0d\x00\x30\x0a\x02\x03\x00\x80\x01\x02\x03\x01\x00\x01"[..]
                .to_vec()
        );
    }

    #[test]
    fn only_real_tokens_are_taken() {
        assert!(is_token(&signed(&json!({"alg": "HS256"}), &json!({}), b"")));
        assert!(!is_token("www.example-of-a-host.test"));
        assert!(!is_token("1.20.300000000000000000000"));
        assert_eq!(bearer("Bearer a.b.c"), "a.b.c");
        assert_eq!(bearer("a.b.c"), "a.b.c");
    }
}
