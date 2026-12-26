//! Broken access control, tested with a second account.
//!
//! The application is crawled again as another user. Pages that only the
//! first account was led to are then requested as the second one. A finding is
//! a page whose own content comes back although nothing the second account
//! sees links to it, and which is refused without a login.

use std::collections::HashSet;

use futures::StreamExt;
use tokio_util::sync::CancellationToken;
use vane_checks::diff::tokenize;
use vane_core::check::Catalog;
use vane_core::http::{HttpExchange, Request, Response};
use vane_core::issue::{Confidence, Finding, Severity};
use vane_core::ScanConfig;
use vane_crawl::{looks_like_logout, request_key, CrawlLimits, SiteMap};
use vane_http::{HttpStack, SendPolicy, StackAuditHttp};

use crate::access_changes::{self, Accounts};
use crate::form_tokens::FormTokens;

const ACCESS_DEF: u32 = 9000429;
/// Requested at the same time.
const PARALLEL: usize = 5;
/// Share of the page's own words the other account must receive.
const SAME: f64 = 0.9;

type Words = HashSet<String>;

fn words(response: &Response) -> Words {
    tokenize(response.body()).filter(|w| w.len() > 1).collect()
}

fn is_document(response: &Response) -> bool {
    let kind = response.header("content-type").unwrap_or("");
    response.status() == 200
        && !response.body().is_empty()
        && ["html", "json", "xml", "pdf", "csv", "text/plain"]
            .iter()
            .any(|k| kind.to_ascii_lowercase().contains(k))
}

/// Names such as `Report.view` that a page mentions at the end of an address,
/// also in data from which a script builds its menu (`#lesson/Report.view`).
fn mentioned(response: &Response) -> HashSet<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r"/([\w-]+(?:\.[\w-]+)+)(?:[^\w./-]|$)").expect("static regex")
    });
    re.captures_iter(&String::from_utf8_lossy(response.body()))
        .map(|c| c[1].to_string())
        .filter(|name| name.len() >= 8)
        .collect()
}

/// Whether `url` ends in one of `names`, as such or with an extension added.
fn ends_in(url: &url::Url, names: &HashSet<String>) -> bool {
    let last = url.path().rsplit('/').next().unwrap_or("");
    names.contains(last)
        || last
            .rsplit_once('.')
            .is_some_and(|(stem, _)| stem.contains('.') && names.contains(stem))
}

/// More pages than this that merely had no link are one finding: rather an
/// area of the site that the second account's crawl did not get to.
const SEPARATE: usize = 5;

fn merge_unlinked(found: Vec<Finding>) -> Vec<Finding> {
    const LISTED: usize = 60;
    let (unlinked, mut out): (Vec<Finding>, Vec<Finding>) = found
        .into_iter()
        .partition(|f| f.confidence == Confidence::Tentative && f.severity == Severity::Medium);
    if unlinked.len() <= SEPARATE {
        out.extend(unlinked);
        return out;
    }
    let pages: Vec<&str> = unlinked
        .iter()
        .skip(1)
        .take(LISTED)
        .map(|f| &f.url[url::Position::BeforePath..])
        .collect();
    let more = match unlinked.len() - 1 - pages.len() {
        0 => String::new(),
        n => format!(", and {n} more"),
    };
    let detail = format!(
        " The same holds for {} other page(s), so this may be a part of the site that is meant for every account: {}{more}.",
        unlinked.len() - 1,
        pages.join(", ")
    );
    out.extend(unlinked.into_iter().next().map(|mut f| {
        f.detail.push_str(&detail);
        f
    }));
    out
}

/// Share of `wanted` that is in `got`.
fn share(wanted: &Words, got: &Words) -> f64 {
    match wanted.len() {
        0 => 0.0,
        n => wanted.intersection(got).count() as f64 / n as f64,
    }
}

/// The scan's settings with the second account in place of the first.
fn second_config(config: &ScanConfig) -> ScanConfig {
    let other = &config.access_control;
    let mut out = config.clone();
    out.session.cookies = other.cookies.clone();
    out.session.username = other.username.clone();
    out.session.password = other.password.clone();
    out.session.totp_secret = other.totp_secret.clone();
    out.session.enabled = config.session.enabled && other.username.is_some();
    // Credentials of the first account must not remain.
    let identifies = |name: &str| {
        ["authorization", "cookie", "x-api-key"].contains(&name.to_ascii_lowercase().as_str())
            || other.headers.keys().any(|k| k.eq_ignore_ascii_case(name))
    };
    out.http.headers.retain(|name, _| !identifies(name));
    out.http.headers.extend(other.headers.clone());
    out
}

/// `request` without the credentials of the account it was recorded with.
/// Scripts of a page add them themselves, for example as `Authorization`.
fn without_identity(request: &Request, config: &ScanConfig) -> Request {
    let raw = request.raw();
    let end = request.parsed().head.end.min(raw.len());
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let identifies = |line: &str| {
        let name = line.split(':').next().unwrap_or("").trim();
        if name.is_empty() {
            return false; // the end of the headers
        }
        ["authorization", "cookie", "x-api-key"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
            || name.eq_ignore_ascii_case(&config.session.token_header)
            || config
                .access_control
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case(name))
    };
    let kept: Vec<&str> = head
        .split("\r\n")
        .enumerate()
        .filter(|(n, line)| *n == 0 || !identifies(line))
        .map(|(_, line)| line)
        .collect();
    let mut out = kept.join("\r\n").into_bytes();
    out.extend_from_slice(&raw[end..]);
    Request::from_raw(request.url.clone(), bytes::Bytes::from(out))
}

/// No account at all.
fn anonymous_config(config: &ScanConfig) -> ScanConfig {
    let mut nobody = config.clone();
    nobody.access_control = Default::default();
    // Whatever header names the second account is identified by.
    nobody.access_control.headers = config.access_control.headers.clone();
    let mut out = second_config(&nobody);
    for name in config.access_control.headers.keys() {
        out.http.headers.remove(name);
    }
    out
}

struct Stacks<'a> {
    first: &'a HttpStack,
    second: HttpStack,
    nobody: HttpStack,
}

#[allow(clippy::too_many_arguments)]
pub async fn findings(
    target: &url::Url,
    config: &ScanConfig,
    sitemap: &SiteMap,
    first: &HttpStack,
    policy: &SendPolicy,
    limits: &CrawlLimits,
    catalog: &dyn Catalog,
    cancel: &CancellationToken,
    on_progress: &impl Fn(String),
) -> anyhow::Result<Vec<Finding>> {
    let stacks = Stacks {
        first,
        second: HttpStack::new(&second_config(config))?,
        nobody: HttpStack::new(&anonymous_config(config))?,
    };
    stacks.second.trust_target(target);
    stacks.nobody.trust_target(target);
    if config.access_control.username.is_some() {
        if !config.session.enabled {
            anyhow::bail!("access_control.username needs the login in [session]");
        }
        let info = stacks.second.login().await?;
        if !info.authenticated {
            anyhow::bail!("the second account could not log in: {}", info.message);
        }
    }

    // What the second account is led to by itself. Nothing is submitted.
    let mut quiet = limits.clone();
    quiet.scope.submit_forms = false;
    let own = vane_crawl::crawl_with_seeds(
        target.clone(),
        Vec::new(),
        &stacks.second,
        policy,
        &quiet,
        |_| {},
    )
    .await;
    // Compared with pages the first account's browser found, so this one needs
    // a browser too: otherwise every page linked by scripts looks private.
    let own = if config.browser.enabled {
        crate::browse::extend(
            target,
            &second_config(config),
            own,
            &mut Vec::new(),
            &stacks.second,
            policy,
            &quiet,
            cancel,
            &|_| {},
        )
        .await
    } else {
        own
    };
    let mut linked: HashSet<String> = HashSet::new();
    // Pages with a record number, without that number.
    let mut kinds: HashSet<String> = HashSet::new();
    let mut seen: Words = Words::new();
    let mut names: HashSet<String> = HashSet::new();
    let fill = limits.scope.fill(first.account_password());
    for page in &own.sitemap.pages {
        linked.insert(request_key(&page.exchange.request));
        let Some(response) = &page.exchange.response else {
            continue;
        };
        seen.extend(words(response));
        if is_document(response) {
            names.extend(mentioned(response));
        }
        let links = vane_crawl::links::extract(&page.exchange.request.url, response);
        // Its forms are not submitted, but it has them: what the first account
        // got by sending the same form with the same values is no secret.
        let forms = vane_crawl::links::forms_as(&page.exchange.request.url, response, true, fill)
            .into_iter()
            .filter(|r| r.parsed().method.eq_ignore_ascii_case("GET"));
        let led_to = links.into_iter().map(Request::get).chain(forms);
        for request in led_to {
            linked.insert(request_key(&request));
            kinds.extend(record_kind(&request.url));
        }
        kinds.extend(record_kind(&page.exchange.request.url));
    }

    let candidates: Vec<&Request> = sitemap
        .pages
        .iter()
        .filter(|p| p.exchange.response.as_ref().is_some_and(is_document))
        .map(|p| &p.exchange.request)
        .filter(|r| {
            r.parsed().method.eq_ignore_ascii_case("GET")
                && r.url.origin() == target.origin()
                && limits.scope.allows(&r.url)
                && !looks_like_logout(r.url.path())
                && !linked.contains(&request_key(r))
                && !ends_in(&r.url, &names)
        })
        .take(config.access_control.max_pages)
        .collect();
    on_progress(format!(
        "access control: the second account was led to {} page(s); testing {} page(s) of the first account",
        own.sitemap.pages.len(),
        candidates.len()
    ));

    let name = config.session.username.as_deref().unwrap_or("");
    let found: Vec<Option<Finding>> = futures::stream::iter(candidates)
        .map(|request| {
            let (stacks, seen) = (&stacks, &seen);
            let other_record = record_kind(&request.url).is_some_and(|k| kinds.contains(&k));
            async move {
                if cancel.is_cancelled() {
                    return None;
                }
                let foreign = without_identity(request, config);
                let known = Known {
                    seen,
                    first_name: name,
                    other_record,
                };
                test(request, &foreign, stacks, policy, known, catalog).await
            }
        })
        .buffer_unordered(PARALLEL)
        .collect()
        .await;
    let mut found: Vec<Finding> = found.into_iter().flatten().collect();
    found.sort_by(|a, b| a.url.cmp(&b.url));
    let mut found = merge_unlinked(found);
    if config.access_control.test_changes && !cancel.is_cancelled() {
        found.extend(
            changes(
                config,
                sitemap,
                &stacks,
                policy,
                &linked,
                catalog,
                cancel,
                on_progress,
            )
            .await,
        );
    }
    on_progress(format!("access control: {} finding(s)", found.len()));
    Ok(found)
}

/// Records of the first account the second one can overwrite.
#[allow(clippy::too_many_arguments)]
async fn changes(
    config: &ScanConfig,
    sitemap: &SiteMap,
    stacks: &Stacks<'_>,
    policy: &SendPolicy,
    linked: &HashSet<String>,
    catalog: &dyn Catalog,
    cancel: &CancellationToken,
    on_progress: &impl Fn(String),
) -> Vec<Finding> {
    let all = [stacks.first, &stacks.second, &stacks.nobody];
    let plain = all.map(|stack| StackAuditHttp::new(stack, policy.clone()));
    let [first, second, nobody] =
        [0, 1, 2].map(|n| FormTokens::new(&plain[n], all[n], policy.clone(), &sitemap.pages));
    let accounts = Accounts {
        first: &first,
        second: &second,
        nobody: &nobody,
    };
    let for_others = |r: &Request| without_identity(r, config);
    let (tested, changed) =
        access_changes::find(&sitemap.pages, linked, &accounts, for_others, cancel).await;
    on_progress(format!(
        "access control: tried to change what {tested} request(s) of the first account write"
    ));
    let def = catalog.lookup(ACCESS_DEF);
    changed
        .into_iter()
        .map(|c| {
            let mut detail = format!(
                "The second account can overwrite a record of the first one. It sent this request with another value in '{}', and {}, a page only the first account is led to, then showed that value instead of the first account's.",
                c.field, c.page
            );
            if c.anybody {
                detail.push_str(" The same request also works without any login.");
            }
            detail.push_str(match c.restored {
                true => " The first account then wrote its own value back.",
                false => " The first account's value could not be written back: check this record.",
            });
            Finding {
                issue_def_id: ACCESS_DEF,
                name: def
                    .as_ref()
                    .map_or_else(|| "Broken access control".into(), |d| d.name.clone()),
                severity: Severity::High,
                confidence: Confidence::Certain,
                detail,
                remediation: def.as_ref().map(|d| d.summary.clone()).unwrap_or_default(),
                url: c.request.url.clone(),
                parameter: Some(c.field),
                evidence: c.evidence,
                oast: vec![],
                cwe: def
                    .iter()
                    .flat_map(|d| d.cwe.iter().cloned())
                    .collect(),
            }
        })
        .collect()
}

/// `url` with its record numbers blanked, or `None` if it has none.
fn record_kind(url: &url::Url) -> Option<String> {
    use crate::scheduler::is_record_id;
    let mut found = false;
    let mut blank = |value: &str| {
        // One or two digits are more often a page or a level.
        let id = value.len() > 2 && is_record_id(value.as_bytes());
        found |= id;
        if id { "#" } else { value }.to_string()
    };
    let path: Vec<String> = url.path().split('/').map(&mut blank).collect();
    let query: Vec<String> = url
        .query_pairs()
        .map(|(name, value)| format!("{name}={}", blank(&value)))
        .collect();
    found.then(|| format!("{}?{}", path.join("/"), query.join("&")))
}

/// What is known about the accounts when a page is tested.
struct Known<'a> {
    /// Words the second account sees on its own pages.
    seen: &'a Words,
    first_name: &'a str,
    /// The second account has the same page with another record number.
    other_record: bool,
}

async fn test(
    request: &Request,
    foreign: &Request,
    stacks: &Stacks<'_>,
    policy: &SendPolicy,
    known: Known<'_>,
    catalog: &dyn Catalog,
) -> Option<Finding> {
    let Known {
        seen, first_name, ..
    } = known;
    // Words of this page alone, and stable over two requests.
    let one = stacks.first.send(request.clone(), policy).await.ok()?;
    let two = stacks.first.send(request.clone(), policy).await.ok()?;
    if !is_document(&one) || !is_document(&two) {
        return None;
    }
    let again = words(&two);
    let own: Words = words(&one)
        .into_iter()
        .filter(|w| again.contains(w) && !seen.contains(w))
        .collect();
    if own.is_empty() {
        return None; // nothing here that the second account does not see anyway
    }
    let theirs = stacks.second.send(foreign.clone(), policy).await.ok()?;
    let received = words(&theirs);
    // The first account's name may be in the page header only.
    let content: Words = own
        .iter()
        .filter(|w| !tokenize(first_name.as_bytes()).any(|n| n == **w))
        .cloned()
        .collect();
    let wanted = if content.is_empty() { &own } else { &content };
    if !is_document(&theirs) || share(wanted, &received) < SAME {
        return None;
    }
    // Everybody may read it.
    let public = stacks.nobody.send(foreign.clone(), policy).await.ok()?;
    if is_document(&public) && share(wanted, &words(&public)) >= SAME {
        return None;
    }

    // Data of the first account itself, not just a page nothing linked to.
    let personal = !first_name.is_empty()
        && tokenize(first_name.as_bytes()).all(|n| own.contains(&n) && received.contains(&n));
    let def = catalog.lookup(ACCESS_DEF);
    let mut sample: Vec<&String> = wanted.iter().collect();
    sample.sort_by_key(|w| (std::cmp::Reverse(w.len()), w.as_str()));
    let sample: Vec<&str> = sample.iter().take(5).map(|w| w.as_str()).collect();
    Some(Finding {
        issue_def_id: ACCESS_DEF,
        name: def
            .as_ref()
            .map_or_else(|| "Broken access control".into(), |d| d.name.clone()),
        // A page that nothing linked to is often just that: a help text or a
        // search result that anybody with an account may open.
        severity: match personal || known.other_record {
            true => Severity::High,
            false => Severity::Medium,
        },
        confidence: match personal {
            true => Confidence::Firm,
            false => Confidence::Tentative,
        },
        detail: format!(
            "The first account's page is also returned to the second account, which no page it can see leads to; without a login it is refused. {} Content of this page that the second account received and sees nowhere else: {}.",
            match personal {
                true => "The content names the first account.",
                false => "Check whether the second account is meant to read it.",
            },
            sample.join(", ")
        ),
        remediation: def.as_ref().map(|d| d.summary.clone()).unwrap_or_default(),
        url: request.url.clone(),
        parameter: None,
        evidence: vec![
            HttpExchange::observed(foreign.clone(), theirs),
            HttpExchange::observed(request.clone(), one),
        ],
        oast: vec![],
        cwe: def
            .map(|d| d.cwe.iter().cloned().collect())
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_in_a_menu_lead_to_pages() {
        let page = |body: &str| {
            let raw = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}");
            Response::from_raw(raw.into(), vane_core::http::ResponseMeta::unmeasured())
        };
        let names = mentioned(&page(
            r##"{"link":"#lesson/Report.view","api":"/api/users","v":"/a/1.2"}"##,
        ));
        let led = |u: &str| ends_in(&format!("http://t.test{u}").parse().unwrap(), &names);
        assert!(led("/overview/Report.view"));
        assert!(led("/Report.view.html"));
        assert!(!led("/Other.view"));
        assert!(!led("/admin/users"), "a plain word says nothing");
    }

    #[test]
    fn many_unlinked_pages_are_one_finding() {
        let finding = |n: usize, severity| Finding {
            issue_def_id: ACCESS_DEF,
            name: "Broken access control".into(),
            severity,
            confidence: Confidence::Tentative,
            detail: "No link.".into(),
            remediation: String::new(),
            url: format!("http://t.test/p{n}").parse().unwrap(),
            parameter: None,
            evidence: vec![],
            oast: vec![],
            cwe: Default::default(),
        };
        let few: Vec<_> = (0..5).map(|n| finding(n, Severity::Medium)).collect();
        assert_eq!(merge_unlinked(few).len(), 5);
        let mut many: Vec<_> = (0..9).map(|n| finding(n, Severity::Medium)).collect();
        many.push(finding(9, Severity::High));
        let merged = merge_unlinked(many);
        assert_eq!(merged.len(), 2, "a record of the first account stays");
        assert!(merged[1].detail.contains("8 other page(s)"));
        assert!(merged[1].detail.contains("/p8."));
    }

    #[test]
    fn record_numbers_are_told_from_other_values() {
        let kind = |u: &str| record_kind(&format!("http://t.test{u}").parse().unwrap());
        assert_eq!(kind("/account?id=800002"), kind("/account?id=800004"));
        assert_eq!(kind("/orders/1234/view"), kind("/orders/98765/view"));
        assert_ne!(kind("/account?id=800002"), kind("/invoice?id=800004"));
        assert_eq!(kind("/help?id=xss&level=2"), None);
    }

    #[test]
    fn recorded_credentials_are_taken_out() {
        let url: url::Url = "http://t.test/a".parse().unwrap();
        let raw = "POST /a HTTP/1.1\r\nHost: t.test\r\nauthorization: Bearer A\r\nX-B: c\r\n\r\nCookie: body";
        let request = Request::from_raw(url, bytes::Bytes::from(raw));
        let clean = without_identity(&request, &ScanConfig::default());
        assert!(clean.header("authorization").is_none());
        assert_eq!(clean.header("x-b"), Some("c"));
        assert_eq!(clean.body(), b"Cookie: body");
    }

    #[test]
    fn accounts_do_not_share_credentials() {
        let mut cfg = ScanConfig::default();
        cfg.session.enabled = true;
        cfg.session.username = Some("ada".into());
        cfg.session.password = Some("one".into());
        cfg.session.cookies.insert("sid".into(), "a".into());
        cfg.http.headers.insert("Authorization".into(), "A".into());
        cfg.http.headers.insert("X-Env".into(), "test".into());
        cfg.access_control
            .headers
            .insert("Authorization".into(), "B".into());

        let second = second_config(&cfg);
        assert_eq!(second.http.headers["Authorization"], "B");
        assert_eq!(second.http.headers["X-Env"], "test");
        assert!(second.session.cookies.is_empty() && !second.session.enabled);

        let nobody = anonymous_config(&cfg);
        assert!(!nobody.http.headers.contains_key("Authorization"));
        assert!(nobody.http.headers.contains_key("X-Env"));

        cfg.access_control.username = Some("bob".into());
        let second = second_config(&cfg);
        assert!(second.session.enabled);
        assert_eq!(second.session.username.as_deref(), Some("bob"));
        assert_eq!(second.session.password, None);
        assert!(!anonymous_config(&cfg).session.enabled);
    }
}
