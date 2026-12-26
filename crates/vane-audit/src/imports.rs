//! Seed requests from the files named in `[api]`.

use std::path::Path;

use anyhow::{Context, Result};
use vane_core::http::Request;
use vane_core::ScanConfig;
use vane_crawl::Scope;

/// Read every configured file. An unreadable one ends the scan before
/// anything is sent; the error names the file and the problem.
pub fn requests(
    config: &ScanConfig,
    target: &url::Url,
    scope: &Scope,
    on_progress: &impl Fn(String),
) -> Result<Vec<Request>> {
    let api = &config.api;
    let mut out = Vec::new();
    let mut add = |kind: &str, path: &str, found: Result<Vec<Request>>| -> Result<()> {
        let found = found.with_context(|| format!("loading {kind} '{path}'"))?;
        let total = found.len();
        let kept: Vec<Request> = found
            .into_iter()
            .filter(|r| scope.allows_operation(r) && !is_login(config, target, r))
            .collect();
        if kept.len() < total {
            on_progress(format!(
                "api: {} operation(s) not sent (state-changing in a passive scan, destructive, or the login itself)",
                total - kept.len()
            ));
        }
        on_progress(format!(
            "api: imported {} operation(s) from {path}",
            kept.len()
        ));
        out.extend(kept);
        Ok(())
    };
    let read = |path: &str| -> Result<String> { Ok(std::fs::read_to_string(path)?) };

    if let Some(path) = api.openapi.as_deref() {
        let found = vane_api::import_openapi_file(Path::new(path), target);
        add("API spec", path, found)?;
    }
    type Importer = fn(&str, &url::Url) -> Result<Vec<Request>>;
    for (kind, path, import) in [
        (
            "Postman collection",
            &api.postman,
            vane_api::import_postman_str as Importer,
        ),
        ("HAR file", &api.har, vane_api::import_har_str),
        ("WSDL file", &api.wsdl, vane_api::import_wsdl_str),
    ] {
        if let Some(path) = path {
            add(
                kind,
                path,
                read(path).and_then(|text| import(&text, target)),
            )?;
        }
    }
    if let Some(path) = api.graphql_schema.as_deref() {
        let found = read(path).and_then(|text| {
            let schema = vane_api::graphql_schema_to_introspection(&text)?;
            let address = api.graphql_url.as_deref().unwrap_or("/graphql");
            let url = target
                .join(address)
                .with_context(|| format!("api.graphql_url '{address}'"))?;
            let allowed =
                |name: &str| !(scope.avoids_destructive() && vane_crawl::looks_destructive(name));
            Ok(vane_crawl::graphql::operations(
                &url,
                schema.as_bytes(),
                allowed,
            ))
        });
        add("GraphQL schema", path, found)?;
    }
    Ok(out)
}

/// Every request in the configured files, without sending anything or leaving
/// anything out. For showing what an import contains.
pub fn preview(config: &ScanConfig, target: &url::Url) -> Result<Vec<Request>> {
    let mut config = config.clone();
    config.session.enabled = false;
    let scope = Scope::from_config(&vane_core::ScopeConfig {
        avoid_destructive: false,
        ..Default::default()
    });
    requests(&config, target, &scope, &|_| {})
}

/// Recorded traffic often contains the login. Sending it again would replace
/// the session of the scan.
fn is_login(config: &ScanConfig, target: &url::Url, request: &Request) -> bool {
    let login = config.session.login_url.as_deref();
    config.session.enabled
        && login
            .and_then(|l| target.join(l).ok())
            .is_some_and(|l| l.path() == request.url.path())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_scans_leave_writing_operations_out() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, content: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, content).unwrap();
            Some(path.to_string_lossy().into_owned())
        };
        let mut config = ScanConfig::default();
        config.scope.read_only = true;
        config.api.postman = file(
            "c.json",
            r#"{"item":[{"request":"{{u}}/a"},{"request":{"method":"POST","url":"{{u}}/b"}},
                {"request":{"method":"PUT","url":"{{u}}/c"}},{"request":{"method":"DELETE","url":"{{u}}/d"}}]}"#,
        );
        config.api.graphql_schema = file(
            "s.graphql",
            "type Query { user(id: ID!): String } type Mutation { rename(id: ID!): String }",
        );
        let target = "http://t.test/".parse().unwrap();
        let limits = vane_crawl::CrawlLimits::from_config(&config);
        let sent = requests(&config, &target, &limits.scope, &|_| {}).unwrap();
        let paths: Vec<&str> = sent.iter().map(|r| r.url.path()).collect();
        assert_eq!(paths, ["/a", "/graphql"]);
        assert!(!vane_crawl::may_change_records(&sent[1]));

        let all = preview(&config, &target).unwrap();
        assert_eq!(all.len(), 6);
        let writing = all.iter().filter(|r| vane_crawl::may_change_records(r));
        assert_eq!(writing.count(), 4);
    }

    #[test]
    fn every_format_is_read_and_the_login_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, content: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, content).unwrap();
            Some(path.to_string_lossy().into_owned())
        };
        let mut config = ScanConfig::default();
        config.session.enabled = true;
        config.session.login_url = Some("http://t.test/login".into());
        config.api.postman = file(
            "c.json",
            r#"{"item":[{"request":"{{u}}/a"},{"request":{"method":"POST","url":"{{u}}/login"}}]}"#,
        );
        config.api.har = file(
            "t.har",
            r#"{"log":{"entries":[{"request":{"method":"GET","url":"http://t.test/b"}}]}}"#,
        );
        config.api.graphql_schema = file(
            "s.graphql",
            "type Query { user(id: ID!): String  deleteAll(id: ID): Int }",
        );
        let target = "http://t.test/".parse().unwrap();
        let limits = vane_crawl::CrawlLimits::from_config(&config);
        let found = requests(&config, &target, &limits.scope, &|_| {}).unwrap();
        let paths: Vec<&str> = found.iter().map(|r| r.url.path()).collect();
        assert_eq!(paths, ["/a", "/b", "/graphql"]);

        config.api.wsdl = file("bad.wsdl", "<oops");
        let error = requests(&config, &target, &limits.scope, &|_| {}).unwrap_err();
        assert!(format!("{error:#}").contains("bad.wsdl"));
    }
}
