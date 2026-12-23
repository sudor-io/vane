//! Endpoints that only take POST.
//!
//! A crawler that finds the address of an API endpoint fetches it, is told
//! `405 Method Not Allowed`, and has nothing to audit: neither the body the
//! endpoint expects nor its field names are known. An XML parser can be tested
//! without either, so each of them is sent a minimal XML document, and those
//! that accept it are audited like any other page.

use bytes::Bytes;
use futures::StreamExt;
use std::collections::HashSet;
use vane_core::active::AuditHttp;
use vane_core::http::{HttpExchange, Request};
use vane_crawl::{CrawledPage, Scope};

/// Endpoints tried per scan.
const MAX_ENDPOINTS: usize = 60;
const DOCUMENT: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><vane/>";

fn takes_only_post(page: &CrawledPage) -> bool {
    page.exchange.response.as_ref().is_some_and(|r| {
        r.status() == 405
            && r.header("allow").is_some_and(|methods| {
                methods
                    .split(',')
                    .any(|m| m.trim().eq_ignore_ascii_case("POST"))
            })
    })
}

fn xml_post(url: &url::Url) -> Request {
    let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
    let target = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let raw = format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{DOCUMENT}",
        DOCUMENT.len()
    );
    Request::from_raw(url.clone(), Bytes::from(raw))
}

/// Pages for the POST-only endpoints among `pages` that accept XML.
pub async fn discover(
    pages: &[CrawledPage],
    scope: &Scope,
    http: &dyn AuditHttp,
    concurrency: usize,
) -> Vec<CrawledPage> {
    // Endpoints whose real request is known are tested with that.
    let mut seen: HashSet<&str> = pages
        .iter()
        .filter(|p| {
            p.exchange
                .request
                .parsed()
                .method
                .eq_ignore_ascii_case("POST")
        })
        .map(|p| p.exchange.request.url.path())
        .collect();
    let requests: Vec<(usize, Request)> = pages
        .iter()
        .filter(|p| takes_only_post(p) && seen.insert(p.exchange.request.url.path()))
        .map(|p| (p.depth, xml_post(&p.exchange.request.url)))
        .filter(|(_, request)| scope.allows_operation(request))
        .take(MAX_ENDPOINTS)
        .collect();
    futures::stream::iter(requests)
        .map(|(depth, request)| async move {
            let response = http.send(request.clone()).await.ok()?;
            let refused = matches!(response.status(), 401 | 403 | 404 | 405 | 406 | 415 | 501);
            (!refused).then(|| CrawledPage {
                exchange: HttpExchange::observed(request, response),
                depth: depth + 1,
            })
        })
        .buffered(concurrency)
        .filter_map(|page| async move { page })
        .collect()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;
    use vane_core::http::{Response, ResponseMeta};

    #[derive(Default)]
    struct App(Mutex<Vec<String>>);

    fn answer(head: &str) -> Response {
        Response::from_raw(
            Bytes::from(format!("HTTP/1.1 {head}\r\n\r\n")),
            ResponseMeta::unmeasured(),
        )
    }

    impl AuditHttp for App {
        fn send<'b>(
            &'b self,
            request: Request,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'b>> {
            let path = request.url.path().to_string();
            assert_eq!(request.parsed().method, "POST");
            assert_eq!(request.body(), DOCUMENT.as_bytes());
            let head = if path == "/json" {
                "415 Unsupported Media Type"
            } else {
                "200 OK"
            };
            self.0.lock().unwrap().push(path);
            Box::pin(async move { Ok(answer(head)) })
        }
    }

    #[tokio::test]
    async fn only_safe_post_endpoints_that_take_xml_are_added() {
        let page = |path: &str, head: &str| CrawledPage {
            exchange: HttpExchange::observed(
                Request::get(format!("http://t.test:81{path}").parse().unwrap()),
                answer(head),
            ),
            depth: 1,
        };
        let refuses = "405 X\r\nAllow: OPTIONS, POST";
        let mut pages = vec![
            page("/book", refuses),
            page("/book", refuses),
            page("/json", refuses),
            page("/put", "405 X\r\nAllow: PUT"),
            page("/deleteAll", refuses),
            page("/plain", "200 OK"),
            page("/form", refuses),
        ];
        pages.push(CrawledPage {
            exchange: HttpExchange::observed(
                xml_post(&"http://t.test:81/form".parse().unwrap()),
                answer("200 OK"),
            ),
            depth: 1,
        });
        let scope = Scope::from_config(&vane_core::ScopeConfig::default());
        let http = App::default();
        let found = discover(&pages, &scope, &http, 4).await;
        let paths: Vec<&str> = found
            .iter()
            .map(|p| p.exchange.request.url.path())
            .collect();
        assert_eq!(paths, ["/book"]);
        assert_eq!(found[0].exchange.request.header("host"), Some("t.test:81"));
        let mut sent = http.0.into_inner().unwrap();
        sent.sort();
        assert_eq!(sent, ["/book", "/json"]);
    }
}
