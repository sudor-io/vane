//! robots.txt sitemap declarations and sitemap.xml URL extraction.

/// Parse `Sitemap:` lines from a robots.txt body, resolving relative
/// references against `robots_url`.
pub fn sitemap_urls(robots_url: &url::Url, robots_body: &str) -> Vec<url::Url> {
    robots_body
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let lower = l.to_ascii_lowercase();
            lower
                .strip_prefix("sitemap:")
                .map(|rest| rest.trim().to_string())
        })
        .filter_map(|u| robots_url.join(&u).ok())
        .collect()
}

/// Extract `<loc>` URLs from a sitemap.xml (or sitemap index) body,
/// resolving relative references against `sitemap_url`.
pub fn sitemap_locations(sitemap_url: &url::Url, xml_body: &str) -> Vec<url::Url> {
    let mut out = Vec::new();
    let mut rest = xml_body;
    while let Some(start) = rest.find("<loc>") {
        let after = &rest[start + 5..];
        if let Some(end) = after.find("</loc>") {
            if let Ok(u) = sitemap_url.join(after[..end].trim()) {
                out.push(u);
            }
            rest = &after[end + 6..];
        } else {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_robots_sitemap_lines_with_relative_resolution() {
        let robots_url: url::Url = "http://t.test/robots.txt".parse().unwrap();
        let body = "User-agent: *\nDisallow: /admin\nSitemap: https://cdn.t.test/sitemap.xml\nsitemap: /other.xml\n";
        let urls = sitemap_urls(&robots_url, body);
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[0].as_str(), "https://cdn.t.test/sitemap.xml");
        assert_eq!(urls[1].as_str(), "http://t.test/other.xml");
    }

    #[test]
    fn parses_sitemap_locations() {
        let base: url::Url = "https://t.test/sitemap.xml".parse().unwrap();
        let xml = "<urlset><url><loc>https://t.test/a</loc></url><url><loc>/b</loc></url></urlset>";
        let urls = sitemap_locations(&base, xml);
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[0].as_str(), "https://t.test/a");
        assert_eq!(urls[1].as_str(), "https://t.test/b"); // relative resolved
    }
}
