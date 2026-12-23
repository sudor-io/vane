//! Disclosure, supply-chain, and transport-integrity passive checks.
//!
//! | Check | Issue |
//! |---|---|
//! | `info.error_disclosure` | stack traces and framework debug/error pages |
//! | `info.version_banner` | server/framework versions in headers |
//! | `info.private_ip` | RFC 1918 / loopback / link-local addresses in responses |
//! | `info.email` | email addresses in responses |
//! | `secrets.exposed` | cloud keys, private keys, and API tokens in responses |
//! | `info.source_map` | JavaScript source maps referenced from production code |
//! | `info.directory_listing` | auto-generated directory indexes |
//! | `transport.mixed_content` | HTTPS pages loading active content over HTTP |
//! | `integrity.sri_missing` | cross-origin scripts/styles without Subresource Integrity |
//! | `deps.vulnerable_js` | JavaScript libraries with known vulnerabilities |

use regex::{Regex, RegexBuilder};
use std::sync::OnceLock;

use vane_core::check::{Check, CheckContext};
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::task::CheckScope;
use vane_core::Phase;

use crate::helpers::{html_document, is_html, new_selector, response};

pub const ERROR_DEF: u32 = 9000400;
pub const BANNER_DEF: u32 = 9000401;
pub const PRIVATE_IP_DEF: u32 = 9000402;
pub const EMAIL_DEF: u32 = 9000403;
pub const SECRET_DEF: u32 = 9000404;
pub const SOURCE_MAP_DEF: u32 = 9000405;
pub const DIR_LISTING_DEF: u32 = 9000406;
pub const MIXED_DEF: u32 = 9000407;
pub const SRI_DEF: u32 = 9000408;
pub const VULN_JS_DEF: u32 = 9000409;
pub const PASSWORD_CHANGE_DEF: u32 = 9000433;

pub fn more_passive_checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(ErrorDisclosure),
        Box::new(VersionBanner),
        Box::new(PrivateIp),
        Box::new(EmailDisclosure),
        Box::new(SecretsExposed),
        Box::new(SourceMap),
        Box::new(DirectoryListing),
        Box::new(MixedContent),
        Box::new(SriMissing),
        Box::new(VulnerableJs),
        Box::new(PasswordChange),
    ]
}

fn re(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .case_insensitive(false)
        .size_limit(1 << 27)
        .build()
        .expect("static regex")
}

fn body_text(ctx: &CheckContext<'_>) -> Option<String> {
    let resp = response(ctx)?;
    Some(String::from_utf8_lossy(resp.body()).into_owned())
}

macro_rules! passive_meta {
    ($id:literal, $def:expr) => {
        fn id(&self) -> &'static str {
            $id
        }
        fn phase(&self) -> Phase {
            Phase::P1
        }
        fn scope(&self) -> CheckScope {
            CheckScope::Request
        }
        fn issue_def_id(&self) -> u32 {
            $def
        }
    };
}

/// Short, single-line excerpt around a match for finding details.
fn excerpt(text: &str, start: usize, end: usize) -> String {
    let s = text[..start]
        .char_indices()
        .rev()
        .nth(40)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let e = text[end..]
        .char_indices()
        .nth(40)
        .map(|(i, _)| end + i)
        .unwrap_or(text.len());
    text[s..e].replace(['\r', '\n', '\t'], " ")
}

// ------------------------------------------------------- password change

struct PasswordChange;
impl Check for PasswordChange {
    passive_meta!("password.change_without_current", PASSWORD_CHANGE_DEF);

    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(doc) = response(ctx).and_then(html_document) else {
            return vec![];
        };
        let (forms, inputs) = (new_selector("form"), new_selector("input"));
        for form in doc.select(&forms) {
            let mut passwords = 0;
            let mut asks_for_more = false;
            for input in form.select(&inputs) {
                let attribute = |name: &str| input.value().attr(name).unwrap_or("");
                let kind = attribute("type").to_ascii_lowercase();
                let name = format!(
                    "{} {} {}",
                    attribute("name"),
                    attribute("id"),
                    attribute("autocomplete")
                )
                .to_ascii_lowercase();
                let has = |words: &[&str]| words.iter().any(|w| name.contains(w));
                match kind.as_str() {
                    "password" => {
                        passwords += 1;
                        // Asked for already, or something else in a password field.
                        asks_for_more |= has(&["current", "old", "existing", "pin", "secret"]);
                    }
                    // Registration, or a reset with a secret from a mail.
                    "hidden" => {
                        asks_for_more |= has(&["reset", "code", "key"])
                            || (has(&["token"]) && !has(&["csrf", "xsrf", "user_token", "verif"]));
                    }
                    "submit" | "button" | "checkbox" => {}
                    _ => asks_for_more |= has(&["user", "mail", "login", "name", "code", "phone"]),
                }
            }
            let address = ctx.exchange.request.url.as_str().to_ascii_lowercase();
            let elsewhere = [
                "regist", "signup", "sign-up", "sign_up", "reset", "setup", "install",
            ]
            .iter()
            .any(|w| address.contains(w));
            if passwords == 2 && !asks_for_more && !elsewhere {
                return vec![ctx.finding(
                    PASSWORD_CHANGE_DEF,
                    "The page has a form with two password fields, for a new password and its repetition, and none for the current password.".into(),
                    Confidence::Tentative,
                )];
            }
        }
        vec![]
    }
}

// ------------------------------------------------------ error disclosure

const ERROR_PATTERNS: &[(&str, &str)] = &[
    (
        r"\bat [a-zA-Z_$][\w$]*(\.[\w$]+)+\([\w$]+\.java:\d+\)",
        "Java stack trace",
    ),
    (
        r"Exception in thread \x22[^\x22]+\x22 [\w.]+(Exception|Error)",
        "Java stack trace",
    ),
    (
        r"\bat [\w.`<>]+\([^)]*\) in [^\n]{1,200}:line \d+",
        ".NET stack trace",
    ),
    (
        r"Server Error in '/[^']*' Application\.",
        "ASP.NET error page",
    ),
    (
        r"System\.[A-Za-z]+(\.[A-Za-z]+)*Exception: ",
        ".NET exception",
    ),
    (r"Traceback \(most recent call last\):", "Python traceback"),
    (
        r#"File "[^"]{1,300}", line \d+, in \w+"#,
        "Python traceback",
    ),
    (
        r"You're seeing this error because you have <code>DEBUG = True</code>",
        "Django debug page",
    ),
    (
        r"<b>(Fatal error|Parse error|Warning)</b>:\s+.{0,300}? in <b>[^<]{1,300}</b> on line <b>\d+</b>",
        "PHP error",
    ),
    (
        r"PHP (Fatal error|Parse error|Warning):\s+.{0,300} in /[^\s]{1,300} on line \d+",
        "PHP error",
    ),
    (
        r"Whoops, looks like something went wrong\.|Illuminate\\[A-Za-z\\]+Exception",
        "Laravel error page",
    ),
    (r"Whitelabel Error Page", "Spring Boot error page"),
    (
        r"\bat (?:[\w.<>]+ )?\(?/[^\s():]{1,300}\.(?:js|ts|mjs):\d+:\d+\)?",
        "Node.js stack trace",
    ),
    (r"[\w/.-]{1,200}\.rb:\d+:in `[^']{1,100}'", "Ruby backtrace"),
    (
        r"ActionController::RoutingError|ActiveRecord::\w+Error",
        "Rails error page",
    ),
    (
        r"<title>Error 500 - Internal Server Error</title>.{0,500}?Apache Tomcat",
        "Tomcat error page",
    ),
    (r"goroutine \d+ \[running\]:", "Go panic"),
];

fn error_regexes() -> &'static [(Regex, &'static str)] {
    static R: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    R.get_or_init(|| ERROR_PATTERNS.iter().map(|(p, l)| (re(p), *l)).collect())
}

struct ErrorDisclosure;
impl Check for ErrorDisclosure {
    passive_meta!("info.error_disclosure", ERROR_DEF);
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(text) = body_text(ctx) else {
            return vec![];
        };
        for (r, label) in error_regexes() {
            if let Some(m) = r.find(&text) {
                return vec![ctx.finding(
                    self.issue_def_id(),
                    format!(
                        "The response contains a {label}: \"{}\". Detailed errors reveal file paths, frameworks, library versions, and code structure that help attackers target other vulnerabilities.",
                        excerpt(&text, m.start(), m.end())
                    ),
                    Confidence::Firm,
                )];
            }
        }
        vec![]
    }
}

// ------------------------------------------------------- version banners

struct VersionBanner;
impl Check for VersionBanner {
    passive_meta!("info.version_banner", BANNER_DEF);
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        static VERSION: OnceLock<Regex> = OnceLock::new();
        let version = VERSION.get_or_init(|| re(r"\d+\.\d+(\.\d+)?"));
        let mut found = Vec::new();
        for name in [
            "server",
            "x-powered-by",
            "x-aspnet-version",
            "x-aspnetmvc-version",
            "x-generator",
            "x-runtime-version",
            "x-drupal-cache",
            "liferay-portal",
        ] {
            if let Some(v) = resp.header(name) {
                if version.is_match(v) || name.starts_with("x-aspnet") {
                    found.push(format!("{name}: {v}"));
                }
            }
        }
        if found.is_empty() {
            return vec![];
        }
        let mut f = ctx.finding(
            self.issue_def_id(),
            format!(
                "Response headers disclose software versions ({}). Version strings let attackers match the deployment to known vulnerabilities without probing.",
                found.join("; ")
            ),
            Confidence::Certain,
        );
        f.severity = Severity::Info;
        vec![f]
    }
}

// ------------------------------------------------------------ private IPs

fn private_ip_regex() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        re(r"\b(10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|169\.254\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b")
    })
}

struct PrivateIp;
impl Check for PrivateIp {
    passive_meta!("info.private_ip", PRIVATE_IP_DEF);
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        // Scanning an internal host: its own address space is not a leak.
        let host = ctx.exchange.request.url.host_str().unwrap_or("");
        if private_ip_regex().is_match(host) || host == "localhost" || host.starts_with("127.") {
            return vec![];
        }
        let mut hay = String::new();
        for (name, value) in resp.parsed().headers.iter().map(|h| (&h.name, &h.value)) {
            hay.push_str(name);
            hay.push_str(": ");
            hay.push_str(value);
            hay.push('\n');
        }
        hay.push_str(&String::from_utf8_lossy(resp.body()));
        let mut ips: Vec<String> = private_ip_regex()
            .find_iter(&hay)
            .filter(|m| {
                // Skip version-like dotted numbers (e.g. "v10.0.0.1-beta").
                let before = hay[..m.start()].chars().next_back();
                !matches!(before, Some('v') | Some('.') | Some('-') | Some('_'))
            })
            .map(|m| m.as_str().to_string())
            .collect();
        ips.sort();
        ips.dedup();
        if ips.is_empty() {
            return vec![];
        }
        ips.truncate(10);
        let mut f = ctx.finding(
            self.issue_def_id(),
            format!(
                "The response discloses private network address(es): {}. Internal addressing helps attackers map infrastructure for SSRF and lateral movement.",
                ips.join(", ")
            ),
            Confidence::Firm,
        );
        f.severity = Severity::Low;
        vec![f]
    }
}

// ----------------------------------------------------------------- emails

struct EmailDisclosure;
impl Check for EmailDisclosure {
    passive_meta!("info.email", EMAIL_DEF);
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(text) = body_text(ctx) else {
            return vec![];
        };
        static R: OnceLock<Regex> = OnceLock::new();
        let r = R
            .get_or_init(|| re(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b"));
        let mut emails: Vec<String> = r
            .find_iter(&text)
            .map(|m| m.as_str().to_ascii_lowercase())
            .filter(|e| {
                let domain = e.rsplit('@').next().unwrap_or("");
                // Asset names like logo@2x.png and documentation domains.
                !matches!(
                    domain.rsplit('.').next().unwrap_or(""),
                    "png" | "jpg" | "jpeg" | "gif" | "svg" | "webp" | "css" | "js"
                ) && !domain.ends_with("example.com")
                    && !domain.ends_with("example.org")
                    && !domain.ends_with("example.net")
                    && !domain.ends_with(".test")
                    && !domain.ends_with(".invalid")
                    && !domain.contains("sentry")
            })
            .collect();
        emails.sort();
        emails.dedup();
        if emails.is_empty() {
            return vec![];
        }
        emails.truncate(10);
        let mut f = ctx.finding(
            self.issue_def_id(),
            format!(
                "The response discloses email address(es): {}. Addresses feed phishing and credential-stuffing campaigns and may reveal internal accounts.",
                emails.join(", ")
            ),
            Confidence::Certain,
        );
        f.severity = Severity::Info;
        vec![f]
    }
}

// ---------------------------------------------------------------- secrets

const SECRET_PATTERNS: &[(&str, &str)] = &[
    (r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "AWS access key id"),
    (
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
        "private key",
    ),
    (r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b", "GitHub token"),
    (
        r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b",
        "GitHub fine-grained token",
    ),
    (r"\bxox[baprs]-[A-Za-z0-9-]{10,72}\b", "Slack token"),
    (
        r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Za-z0-9]{20,30}",
        "Slack webhook",
    ),
    (r"\bAIza[0-9A-Za-z_-]{35}\b", "Google API key"),
    (
        r"\b(sk|rk)_live_[0-9a-zA-Z]{24,99}\b",
        "Stripe live secret key",
    ),
    (
        r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
        "SendGrid API key",
    ),
    (r"\bglpat-[A-Za-z0-9_-]{20}\b", "GitLab token"),
    (r"\bnpm_[A-Za-z0-9]{36}\b", "npm token"),
    (
        r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b",
        "OpenAI API key",
    ),
    (
        r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,120}\b",
        "Anthropic API key",
    ),
    (
        r"\bAC[a-f0-9]{32}\b.{0,80}\b[a-f0-9]{32}\b",
        "Twilio credentials",
    ),
];

fn secret_regexes() -> &'static [(Regex, &'static str)] {
    static R: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    R.get_or_init(|| SECRET_PATTERNS.iter().map(|(p, l)| (re(p), *l)).collect())
}

/// Mask all but the first 6 and last 2 characters.
fn mask(s: &str) -> String {
    if s.len() <= 10 {
        return "*".repeat(s.len());
    }
    format!("{}…{}", &s[..6], &s[s.len() - 2..])
}

struct SecretsExposed;
impl Check for SecretsExposed {
    passive_meta!("secrets.exposed", SECRET_DEF);
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(text) = body_text(ctx) else {
            return vec![];
        };
        let mut hits = Vec::new();
        for (r, label) in secret_regexes() {
            if let Some(m) = r.find(&text) {
                hits.push(format!("{label} ({})", mask(m.as_str())));
            }
        }
        if hits.is_empty() {
            return vec![];
        }
        let mut f = ctx.finding(
            self.issue_def_id(),
            format!(
                "The response contains credential material: {}. Anyone who can load this response can use the credential with the privileges it grants. Revoke and rotate it, and move it server-side.",
                hits.join(", ")
            ),
            Confidence::Firm,
        );
        f.severity = Severity::High;
        vec![f]
    }
}

// ------------------------------------------------------------ source maps

struct SourceMap;
impl Check for SourceMap {
    passive_meta!("info.source_map", SOURCE_MAP_DEF);
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let ct = resp
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        let path = ctx.exchange.request.url.path().to_ascii_lowercase();
        let is_js = ct.contains("javascript") || path.ends_with(".js") || path.ends_with(".mjs");
        let header = resp
            .header("sourcemap")
            .or_else(|| resp.header("x-sourcemap"));
        let reference = if let Some(h) = header {
            Some(h.to_string())
        } else if is_js {
            let text = String::from_utf8_lossy(resp.body());
            text.rfind("//# sourceMappingURL=").map(|i| {
                text[i + 21..]
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
        } else {
            None
        };
        let Some(reference) = reference.filter(|r| !r.is_empty() && !r.starts_with("data:")) else {
            return vec![];
        };
        let mut f = ctx.finding(
            self.issue_def_id(),
            format!(
                "Production JavaScript references a source map ({reference}). Source maps expose original source code, comments, and internal paths; serve them only to authorised users."
            ),
            Confidence::Firm,
        );
        f.severity = Severity::Info;
        vec![f]
    }
}

// ------------------------------------------------------ directory listing

struct DirectoryListing;
impl Check for DirectoryListing {
    passive_meta!("info.directory_listing", DIR_LISTING_DEF);
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        if !is_html(resp) || resp.status() != 200 {
            return vec![];
        }
        let text = String::from_utf8_lossy(resp.body());
        let head = text.get(..2048).unwrap_or(&text);
        let server = if head.contains("<title>listing directory ") {
            "Node.js"
        } else if head.contains("<title>Directory Listing For [") {
            "Tomcat"
        } else if head.contains("<title>Directory: /") {
            "Jetty"
        } else if text.contains("<title>Index of /")
            && (text.contains("Parent Directory") || text.contains(">Name</a>"))
        {
            "Apache/nginx-style"
        } else if text.contains("<title>Directory listing for /") {
            "Python http.server"
        } else if text.contains("[To Parent Directory]") {
            "IIS"
        } else if text.contains("<h1>Index of /") && text.contains("<a href=\"../\">../</a>") {
            "nginx autoindex"
        } else {
            return vec![];
        };
        let mut f = ctx.finding(
            self.issue_def_id(),
            format!(
                "The server returned an automatically generated {server} directory listing. Listings reveal backup files, configuration, and unlinked content."
            ),
            Confidence::Certain,
        );
        f.severity = Severity::Low;
        vec![f]
    }
}

// ----------------------------------------------------------- mixed content

struct MixedContent;
impl Check for MixedContent {
    passive_meta!("transport.mixed_content", MIXED_DEF);
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        if ctx.exchange.request.url.scheme() != "https" {
            return vec![];
        }
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let Some(doc) = html_document(resp) else {
            return vec![];
        };
        let mut active = Vec::new();
        for (sel, attr) in [
            ("script[src]", "src"),
            ("iframe[src]", "src"),
            ("link[rel~=stylesheet][href]", "href"),
            ("object[data]", "data"),
            ("embed[src]", "src"),
            ("form[action]", "action"),
        ] {
            for el in doc.select(&new_selector(sel)) {
                if let Some(v) = el.value().attr(attr) {
                    if v.trim().to_ascii_lowercase().starts_with("http://") {
                        active.push(v.trim().to_string());
                    }
                }
            }
        }
        if active.is_empty() {
            return vec![];
        }
        active.sort();
        active.dedup();
        active.truncate(5);
        let mut f = ctx.finding(
            self.issue_def_id(),
            format!(
                "This HTTPS page loads active content or submits forms over plain HTTP ({}). A network attacker can modify that content and take over the page despite TLS.",
                active.join(", ")
            ),
            Confidence::Certain,
        );
        f.severity = Severity::Low;
        vec![f]
    }
}

// ------------------------------------------------------- SRI missing

struct SriMissing;
impl Check for SriMissing {
    passive_meta!("integrity.sri_missing", SRI_DEF);
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let Some(doc) = html_document(resp) else {
            return vec![];
        };
        let page = &ctx.exchange.request.url;
        let mut missing = Vec::new();
        for (sel, attr) in [
            ("script[src]", "src"),
            ("link[rel~=stylesheet][href]", "href"),
        ] {
            for el in doc.select(&new_selector(sel)) {
                let Some(v) = el.value().attr(attr) else {
                    continue;
                };
                let Ok(u) = page.join(v.trim()) else { continue };
                if u.host_str() == page.host_str() || el.value().attr("integrity").is_some() {
                    continue;
                }
                if matches!(u.scheme(), "http" | "https") {
                    missing.push(u.to_string());
                }
            }
        }
        if missing.is_empty() {
            return vec![];
        }
        missing.sort();
        missing.dedup();
        missing.truncate(5);
        let mut f = ctx.finding(
            self.issue_def_id(),
            format!(
                "Cross-origin resources are loaded without Subresource Integrity: {}. If the third-party host is compromised, its code runs with this origin's privileges.",
                missing.join(", ")
            ),
            Confidence::Certain,
        );
        f.severity = Severity::Info;
        vec![f]
    }
}

// --------------------------------------------- vulnerable JS libraries

/// (library, detection regexes capturing the version, first fixed version,
/// advisory summary).
struct Lib {
    name: &'static str,
    patterns: &'static [&'static str],
    fixed: &'static str,
    advisory: &'static str,
}

const LIBS: &[Lib] = &[
    Lib {
        name: "jQuery",
        patterns: &[
            r"jquery[.-](\d+\.\d+\.\d+)(?:\.min|\.slim)?\.js",
            r"/jquery/(\d+\.\d+\.\d+)/",
            r"jquery@(\d+\.\d+\.\d+)",
            r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)",
        ],
        fixed: "3.5.0",
        advisory: "CVE-2020-11022 / CVE-2020-11023 (XSS in htmlPrefilter / option handling)",
    },
    Lib {
        name: "jQuery UI",
        patterns: &[r"jquery-ui[.-](\d+\.\d+\.\d+)", r"jQuery UI - v(\d+\.\d+\.\d+)"],
        fixed: "1.13.2",
        advisory: "CVE-2021-41182/41183/41184, CVE-2022-31160 (XSS)",
    },
    Lib {
        name: "AngularJS",
        patterns: &[r"angular[.-](1\.\d+\.\d+)(?:\.min)?\.js", r"/angular\.js/(1\.\d+\.\d+)/", r"AngularJS v(1\.\d+\.\d+)"],
        fixed: "1.8.3",
        advisory: "end-of-life; multiple sandbox-escape/XSS and ReDoS advisories (e.g. CVE-2022-25869)",
    },
    Lib {
        name: "Bootstrap",
        patterns: &[r"bootstrap[.-](\d+\.\d+\.\d+)(?:\.min)?\.js", r"/bootstrap/(\d+\.\d+\.\d+)/", r"Bootstrap v(\d+\.\d+\.\d+)"],
        fixed: "3.4.1",
        advisory: "CVE-2018-14040/14041/14042, CVE-2019-8331 (XSS in data attributes/tooltips); 4.x fixed in 4.3.1",
    },
    Lib {
        name: "Lodash",
        patterns: &[r"lodash[.-](\d+\.\d+\.\d+)", r"/lodash\.js/(\d+\.\d+\.\d+)/", r"lodash@(\d+\.\d+\.\d+)", r"var VERSION = '(\d+\.\d+\.\d+)';[\s\S]{0,400}lodash"],
        fixed: "4.17.21",
        advisory: "CVE-2021-23337 (command injection in template), CVE-2020-8203 (prototype pollution)",
    },
    Lib {
        name: "Moment.js",
        patterns: &[r"moment[.-](\d+\.\d+\.\d+)", r"/moment\.js/(\d+\.\d+\.\d+)/", r"//! version : (\d+\.\d+\.\d+)"],
        fixed: "2.29.4",
        advisory: "CVE-2022-31129 (ReDoS in RFC 2822 parsing), CVE-2022-24785 (path traversal)",
    },
    Lib {
        name: "Handlebars",
        patterns: &[r"handlebars[.-]v?(\d+\.\d+\.\d+)", r"Handlebars v(\d+\.\d+\.\d+)"],
        fixed: "4.7.7",
        advisory: "CVE-2021-23369 / CVE-2021-23383 (remote code execution via templates)",
    },
    Lib {
        name: "DOMPurify",
        patterns: &[r"purify[.-](\d+\.\d+\.\d+)", r"DOMPurify (\d+\.\d+\.\d+)"],
        fixed: "2.4.2",
        advisory: "multiple mXSS sanitizer bypasses fixed through 2.x (e.g. CVE-2020-26870)",
    },
];

fn lib_regexes() -> &'static Vec<(usize, Regex)> {
    static R: OnceLock<Vec<(usize, Regex)>> = OnceLock::new();
    R.get_or_init(|| {
        LIBS.iter()
            .enumerate()
            .flat_map(|(i, lib)| {
                lib.patterns.iter().map(move |p| {
                    (
                        i,
                        RegexBuilder::new(p)
                            .case_insensitive(true)
                            .size_limit(1 << 27)
                            .build()
                            .expect("static regex"),
                    )
                })
            })
            .collect()
    })
}

/// Numeric dotted-version comparison (`a < b`).
pub fn version_lt(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> Vec<u32> { v.split('.').map(|p| p.parse().unwrap_or(0)).collect() };
    let (x, y) = (parse(a), parse(b));
    for i in 0..x.len().max(y.len()) {
        let (p, q) = (
            x.get(i).copied().unwrap_or(0),
            y.get(i).copied().unwrap_or(0),
        );
        if p != q {
            return p < q;
        }
    }
    false
}

/// Libraries with known-vulnerable versions found in a URL or JS body.
pub fn vulnerable_libraries(
    url: &str,
    body: &str,
) -> Vec<(String, String, &'static str, &'static str)> {
    let mut out: Vec<(String, String, &'static str, &'static str)> = Vec::new();
    let head: String = body.chars().take(4_000).collect();
    for (idx, r) in lib_regexes() {
        let lib = &LIBS[*idx];
        if out.iter().any(|(n, ..)| n == lib.name) {
            continue;
        }
        let version = r
            .captures(url)
            .or_else(|| r.captures(&head))
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string());
        let Some(v) = version else { continue };
        // Bootstrap 4.x has its own fixed line.
        let fixed = if lib.name == "Bootstrap" && v.starts_with("4.") {
            "4.3.1"
        } else {
            lib.fixed
        };
        if lib.name == "Bootstrap" && v.starts_with("5.") {
            continue;
        }
        if version_lt(&v, fixed) {
            out.push((lib.name.to_string(), v, fixed, lib.advisory));
        }
    }
    out
}

struct VulnerableJs;
impl Check for VulnerableJs {
    passive_meta!("deps.vulnerable_js", VULN_JS_DEF);
    fn run(&self, ctx: &CheckContext<'_>) -> Vec<Finding> {
        let Some(resp) = response(ctx) else {
            return vec![];
        };
        let url = ctx.exchange.request.url.as_str();
        let ct = resp
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_js = ct.contains("javascript") || url.contains(".js");
        let mut hits = if is_js {
            vulnerable_libraries(url, &String::from_utf8_lossy(resp.body()))
        } else {
            Vec::new()
        };
        // HTML pages: scan referenced script URLs (CDN references).
        if let Some(doc) = html_document(resp) {
            for el in doc.select(&new_selector("script[src]")) {
                if let Some(src) = el.value().attr("src") {
                    for h in vulnerable_libraries(src, "") {
                        if !hits.iter().any(|x| x.0 == h.0) {
                            hits.push(h);
                        }
                    }
                }
            }
        }
        if hits.is_empty() {
            return vec![];
        }
        let detail = hits
            .iter()
            .map(|(n, v, fixed, adv)| format!("{n} {v} (fixed in {fixed}: {adv})"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut f = ctx.finding(
            self.issue_def_id(),
            format!(
                "The application uses JavaScript libraries with known vulnerabilities: {detail}."
            ),
            Confidence::Firm,
        );
        f.severity = Severity::Medium;
        vec![f]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use vane_core::http::{HttpExchange, Request, Response, ResponseMeta};

    fn run(check: &dyn Check, url: &str, head: &str, body: &str) -> Vec<Finding> {
        let req = Request::get(url.parse().unwrap());
        let resp = Response::from_raw(
            Bytes::from(format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\n{body}")),
            ResponseMeta::unmeasured(),
        );
        let ex = HttpExchange::observed(req, resp);
        let catalog = crate::TomlCatalog::embedded();
        check.run(&CheckContext {
            exchange: &ex,
            catalog: &catalog,
        })
    }

    #[test]
    fn error_pages_detected_and_plain_pages_not() {
        let java = "java.lang.NullPointerException\n\tat com.acme.web.UserController.show(UserController.java:42)";
        assert_eq!(
            run(
                &ErrorDisclosure,
                "http://a.test/",
                "Content-Type: text/html",
                java
            )
            .len(),
            1
        );
        let py = "Traceback (most recent call last):\n  File \"/app/views.py\", line 12, in index";
        assert_eq!(
            run(
                &ErrorDisclosure,
                "http://a.test/",
                "Content-Type: text/html",
                py
            )
            .len(),
            1
        );
        let docs =
            "<p>Read the Java docs at the reference page. Errors are handled at the edge.</p>";
        assert!(run(
            &ErrorDisclosure,
            "http://a.test/",
            "Content-Type: text/html",
            docs
        )
        .is_empty());
    }

    #[test]
    fn banners_private_ips_emails() {
        assert_eq!(
            run(
                &VersionBanner,
                "http://a.test/",
                "Server: Apache/2.4.29 (Ubuntu)",
                ""
            )
            .len(),
            1
        );
        assert!(run(&VersionBanner, "http://a.test/", "Server: nginx", "").is_empty());
        assert_eq!(
            run(
                &PrivateIp,
                "https://a.test/",
                "Content-Type: text/html",
                "backend 10.0.3.17 up"
            )
            .len(),
            1
        );
        assert!(run(
            &PrivateIp,
            "https://a.test/",
            "Content-Type: text/html",
            "version v10.0.0.1"
        )
        .is_empty());
        assert!(run(
            &PrivateIp,
            "http://10.0.0.5/",
            "Content-Type: text/html",
            "10.0.3.17"
        )
        .is_empty());
        assert_eq!(
            run(
                &EmailDisclosure,
                "http://a.test/",
                "Content-Type: text/html",
                "mail ops@acme.io"
            )
            .len(),
            1
        );
        assert!(run(
            &EmailDisclosure,
            "http://a.test/",
            "Content-Type: text/html",
            "logo@2x.png user@example.com"
        )
        .is_empty());
    }

    #[test]
    fn secrets_are_detected_and_masked() {
        let f = run(
            &SecretsExposed,
            "http://a.test/app.js",
            "Content-Type: application/javascript",
            "const k='AKIAIOSFODNN7EXAMPLE';",
        );
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("AKIAIO…LE"));
        assert!(!f[0].detail.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(run(
            &SecretsExposed,
            "http://a.test/",
            "Content-Type: text/html",
            "AKIA is a prefix"
        )
        .is_empty());
    }

    #[test]
    fn listing_mixed_content_and_sri() {
        let listing =
            "<html><title>Index of /backup</title><a href=\"/\">Parent Directory</a></html>";
        assert_eq!(
            run(
                &DirectoryListing,
                "http://a.test/backup/",
                "Content-Type: text/html",
                listing
            )
            .len(),
            1
        );
        for title in [
            "listing directory /ftp",
            "Directory Listing For [/files/]",
            "Directory: /files/",
        ] {
            let listing = format!("<html><head><title>{title}</title></head></html>");
            let f = run(
                &DirectoryListing,
                "http://a.test/files",
                "Content-Type: text/html",
                &listing,
            );
            assert_eq!(f.len(), 1, "{title}");
        }
        let page = "<script src=\"http://cdn.other.test/x.js\"></script>";
        assert_eq!(
            run(
                &MixedContent,
                "https://a.test/",
                "Content-Type: text/html",
                page
            )
            .len(),
            1
        );
        assert!(run(
            &MixedContent,
            "http://a.test/",
            "Content-Type: text/html",
            page
        )
        .is_empty());
        let sri = "<script src=\"https://cdn.other.test/x.js\"></script><script src=\"/local.js\"></script><script src=\"https://cdn.other.test/y.js\" integrity=\"sha384-x\"></script>";
        let f = run(
            &SriMissing,
            "https://a.test/",
            "Content-Type: text/html",
            sri,
        );
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("x.js") && !f[0].detail.contains("y.js"));
    }

    #[test]
    fn vulnerable_libraries_by_url_and_banner() {
        assert!(version_lt("3.4.1", "3.5.0"));
        assert!(!version_lt("3.5.0", "3.5.0"));
        assert!(!version_lt("3.10.0", "3.5.0"));
        let hits = vulnerable_libraries("https://code.jquery.com/jquery-3.4.1.min.js", "");
        assert_eq!(hits[0].0, "jQuery");
        assert!(vulnerable_libraries("https://code.jquery.com/jquery-3.7.1.min.js", "").is_empty());
        let hits = vulnerable_libraries(
            "/static/vendor.js",
            "/*! jQuery v1.12.4 | (c) jQuery Foundation */",
        );
        assert_eq!(hits[0].1, "1.12.4");
        let page = "<script src=\"https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.15/lodash.min.js\"></script>";
        let f = run(
            &VulnerableJs,
            "https://a.test/",
            "Content-Type: text/html",
            page,
        );
        assert_eq!(f.len(), 1);
        assert!(f[0].detail.contains("Lodash 4.17.15"));
        assert!(vulnerable_libraries("/bootstrap/5.3.0/bootstrap.min.js", "").is_empty());
        assert_eq!(
            vulnerable_libraries("/bootstrap/4.1.0/js/bootstrap.min.js", "")[0].2,
            "4.3.1"
        );
    }

    #[test]
    fn source_maps() {
        let js = "console.log(1);\n//# sourceMappingURL=app.js.map";
        assert_eq!(
            run(
                &SourceMap,
                "http://a.test/app.js",
                "Content-Type: application/javascript",
                js
            )
            .len(),
            1
        );
        let inline = "x;\n//# sourceMappingURL=data:application/json;base64,e30=";
        assert!(run(
            &SourceMap,
            "http://a.test/app.js",
            "Content-Type: application/javascript",
            inline
        )
        .is_empty());
    }
}
