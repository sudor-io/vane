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
use vane_http::{HttpStack, SendPolicy};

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
    let mut linked: HashSet<String> = HashSet::new();
    let mut seen: Words = Words::new();
    for page in &own.sitemap.pages {
        linked.insert(request_key(&page.exchange.request));
        let Some(response) = &page.exchange.response else {
            continue;
        };
        seen.extend(words(response));
        let links = vane_crawl::links::extract(&page.exchange.request.url, response);
        linked.extend(links.into_iter().map(|u| request_key(&Request::get(u))));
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
            async move {
                if cancel.is_cancelled() {
                    return None;
                }
                test(request, stacks, policy, seen, name, catalog).await
            }
        })
        .buffer_unordered(PARALLEL)
        .collect()
        .await;
    let mut found: Vec<Finding> = found.into_iter().flatten().collect();
    found.sort_by(|a, b| a.url.cmp(&b.url));
    on_progress(format!("access control: {} finding(s)", found.len()));
    Ok(found)
}

async fn test(
    request: &Request,
    stacks: &Stacks<'_>,
    policy: &SendPolicy,
    seen: &Words,
    first_name: &str,
    catalog: &dyn Catalog,
) -> Option<Finding> {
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
    let theirs = stacks.second.send(request.clone(), policy).await.ok()?;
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
    let public = stacks.nobody.send(request.clone(), policy).await.ok()?;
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
        severity: Severity::High,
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
            HttpExchange::observed(request.clone(), theirs),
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
