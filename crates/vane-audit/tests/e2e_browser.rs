//! Browser mode against a small script-driven site. Needs an installed Chrome
//! or Chromium; without one the tests say so and pass.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use vane_core::ScanConfig;

const DOM_XSS: u32 = 9000428;

fn html(body: &str) -> String {
    let page = format!("<!doctype html><html><body>{body}</body></html>");
    reply("200 OK", "text/html", &page)
}

fn reply(status: &str, ct: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

const APP: &str = r##"
const get = u => fetch(u).then(r => r.text());
function show() {
  const out = document.getElementById('out');
  const [route, query] = location.hash.slice(1).split('?');
  const q = new URLSearchParams(query || '').get('q');
  if (route === '/find') { out.innerHTML = 'You searched for ' + q; get('/api/' + 'find?q=1'); }
  else if (route === '/safe') { out.textContent = 'You searched for ' + q; }
  else out.innerHTML = '<a href="#/find?q=a">find</a> <a href="#/safe?q=a">safe</a> ' +
    '<a href="' + ['/built', 'by', 'script'].join('-') + '">more</a> ' +
    '<input name="amount"><button id="buy">Buy</button><button id="wipe">Delete account</button>';
  const on = (id, f) => { const e = document.getElementById(id); if (e) e.onclick = f; };
  on('buy', () => fetch('/api/' + 'buy', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({amount: document.querySelector('[name=amount]').value})}));
  on('wipe', () => fetch('/api/' + 'wipe', {method: 'POST', body: 'x'}));
}
addEventListener('hashchange', show); show();
fetch('http://other.invalid/track').catch(() => {});
"##;

const MENU: &str = r##"
const item = (parent, text, f) => {
  const e = document.createElement('div');
  e.textContent = text;
  e.addEventListener('click', f);
  document.getElementById(parent).append(e);
};
for (const kind of ['Files', 'Tokens', 'Pictures'])
  item('kinds', kind, () => {
    levels.innerHTML = detail.innerHTML = '';
    for (const level of ['LEVEL_1', 'LEVEL_2'])
      item('levels', level, () => {
        detail.innerHTML = '<input id=name><input type=file id=file><b id=load>Load</b>';
        document.getElementById('load').addEventListener('click', () => {
          const url = ['', 'api', kind, level].join('/');
          if (kind !== 'Pictures') return fetch(url + '?name=' + document.getElementById('name').value);
          const form = new FormData();
          form.append('picture', document.getElementById('file').files[0]);
          const x = new XMLHttpRequest(); x.open('POST', url); x.send(form);
        });
      });
  });
"##;

/// Loads in steps, as module loaders do, before it asks for anything.
const STEPS: &str = r##"
let steps = 0;
const step = () => ++steps < 8 ? setTimeout(step, 10) : fetch('/api' + location.pathname);
step();
"##;

/// Opens with its first entry shown. Pressing that one again does nothing.
const TABS: &str = r##"
let shown;
const show = n => {
  if (shown === n) return;
  shown = n;
  detail.innerHTML = '<button>Load</button>';
  detail.firstChild.onclick = () => fetch('/api/tab/' + ['one', 'two', 'three'][n]);
};
const begin = () => {
  tabs.innerHTML = '<div>First</div><div>Second</div><div>Third</div>';
  [...tabs.children].forEach((e, n) => e.addEventListener('click', () => show(n)));
  show(0);
};
"##;

/// Loads more parts than the page limit allows, and shows links before a form.
const CROWDED: &str = r##"
const at = (...parts) => ['', ...parts].join('/');
for (let n = 0; n < 8; n++) fetch(at('api', 'part', n));
o.innerHTML = [1, 2, 3, 4, 5, 6].map(n => `<a href="${at('plain', n)}">${n}</a>`).join('') +
  `<form method=post action="${at('api', 'signup')}"><input name=who></form>`;
"##;

fn answer(head: &str) -> String {
    let target = head.split(' ').nth(1).unwrap_or("/");
    // The value of `?word=`, as frameworks answer: a page for whoever opens
    // the address, plain text for a script that takes anything.
    let word = || {
        let query = target.split_once('?').map_or("", |(_, q)| q);
        let mut pairs = url::form_urlencoded::parse(query.as_bytes());
        pairs.next().map_or(String::new(), |(_, v)| v.into_owned())
    };
    let opened = head.contains("text/html");
    match target.split('?').next().unwrap_or("/") {
        "/" => html("<div id=out></div><script src=/app.js></script>"),
        "/app.js" => reply("200 OK", "application/javascript", APP),
        // The value is written by a script; `/encoded` does it properly.
        "/lang" => html("<script>document.write('<option>' + decodeURIComponent(location.search.slice(6)) + '</option>')</script>"),
        "/encoded" => html("<p id=p></p><script>document.getElementById('p').textContent = decodeURIComponent(location.search)</script>"),
        "/jump" => html("<script>if (location.hash) location = decodeURIComponent(location.hash.slice(1))</script>"),
        "/inbox" => html("<p id=p></p><script>addEventListener('message', e => { if (e.data.type === 'note') p.innerHTML = e.data.text })</script>"),
        "/inbox-safe" => html("<p id=p></p><script>addEventListener('message', e => { if (e.origin === location.origin) p.innerHTML = e.data })</script>"),
        "/kept" => html("<p id=p></p><script>p.innerHTML = 'Theme: ' + (localStorage.getItem('theme') || 'none')</script>"),
        "/from" => html("<p id=p></p><script>p.innerHTML = 'You came from ' + decodeURIComponent(document.referrer)</script>"),
        "/named" => html("<p id=p></p><script>p.innerHTML = window.name</script>"),
        // Two menus deep, without a single button or link.
        "/menu" => html("<div id=kinds></div><div id=levels></div><div id=detail></div><script src=/menu.js></script>"),
        "/menu.js" => reply("200 OK", "application/javascript", MENU),
        "/greet" => html("<input id=who><button id=go>Go</button><p id=p></p><script>go.addEventListener('click', () => { p.innerHTML = 'Hello ' + who.value })</script>"),
        "/greet-safe" => html("<input id=whom><button id=go>Go</button><p id=p></p><script>go.addEventListener('click', () => { p.textContent = whom.value })</script>"),
        // The text goes into the address, and from there into the page.
        "/typed-link" => html("<input id=term><button id=go>Go</button><p id=p></p><script>\
            const show = () => { p.innerHTML = decodeURIComponent(location.hash.split('term=')[1] || '') };\
            go.addEventListener('click', () => { location.hash = '#/look?term=' + encodeURIComponent(term.value) });\
            addEventListener('hashchange', show); show()</script>"),
        "/built-by-script" => html("<a href='/menu'>m</a><a href='/typed-link'>t</a><a href='/greet'>g</a><a href='/greet-safe'>h</a>\
            <a href='/lang?lang=en'>l</a><a href='/encoded?lang=en'>e</a><a href='/jump'>j</a>\
            <a href='/inbox'>i</a><a href='/inbox-safe'>s</a><a href='/kept'>k</a><a href='/from'>f</a><a href='/named'>n</a>\
            <a href='/asks'>a</a><a href='/tabs'>b</a><a href='/tabs-later'>d</a><a href='/late-a'>1</a><a href='/late-b'>2</a><a href='/late-c'>3</a>"),
        "/late-a" | "/late-b" | "/late-c" => html(&format!("<script>{STEPS}</script>")),
        "/crowded" => html(&format!("<div id=o></div><script>{CROWDED}</script>")),
        "/tabs" => html(&format!("<div id=tabs></div><div id=detail></div><script>{TABS}; begin()</script>")),
        "/tabs-later" => html(&format!("<button onclick='begin()'>Lesson</button><div id=tabs></div><div id=detail></div><script>{}</script>", TABS.replace("/api/tab/", "/api/later/"))),
        "/asks" => html("<script>fetch('/api/' + 'word?word=vane'); fetch('/api/' + 'word-safe?word=vane')</script>"),
        "/api/word" if opened => html(&word()),
        "/api/word" | "/api/word-safe" => reply("200 OK", "text/plain", &word()),
        t if t.starts_with("/api/") => reply("200 OK", "application/json", "{\"ok\":1}"),
        _ => reply("404 Not Found", "text/plain", "none"),
    }
}

/// Serves the site and keeps every request as `METHOD target body`.
async fn site() -> (url::Url, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = head
                            .lines()
                            .filter_map(|l| l.split_once(':'))
                            .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse().ok())
                            .unwrap_or(0);
                        if body.len() >= length || n == 0 {
                            let mut line = head.lines().next().unwrap_or("").split(' ');
                            let method = line.next().unwrap_or("");
                            let target = line.next().unwrap_or("/");
                            seen.lock()
                                .unwrap()
                                .push(format!("{method} {target} {body}"));
                            let _ = stream.write_all(answer(head).as_bytes()).await;
                            let _ = stream.shutdown().await;
                            return;
                        }
                    }
                    if n == 0 {
                        return;
                    }
                }
            });
        }
    });
    (base.parse().unwrap(), log)
}

fn config() -> Option<ScanConfig> {
    let mut cfg = ScanConfig::default();
    cfg.browser.enabled = true;
    if vane_browser::find(&cfg.browser).is_none() {
        eprintln!("skipped: no Chrome or Chromium installed");
        return None;
    }
    Some(cfg)
}

#[tokio::test]
async fn pages_built_by_scripts_are_explored_and_tested() {
    let Some(cfg) = config() else {
        return;
    };
    let (target, log) = site().await;
    let messages = Mutex::new(Vec::new());
    let output = vane_audit::run_passive_scan(target, cfg, CancellationToken::new(), |m| {
        messages.lock().unwrap().push(m)
    })
    .await
    .unwrap();
    let messages = messages.into_inner().unwrap().join("\n");
    let log = log.lock().unwrap().join("\n");

    // Reached only by running scripts and pressing buttons.
    let urls: Vec<String> = output
        .sitemap
        .pages
        .iter()
        .map(|p| p.exchange.request.url[url::Position::BeforePath..].to_string())
        .collect();
    for expected in [
        "/built-by-script",
        "/api/find?q=1",
        "/api/buy",
        "/lang?lang=en",
        "/api/Files/LEVEL_1?name=Vane",
        "/api/Files/LEVEL_2?name=Vane",
        "/api/Tokens/LEVEL_2?name=Vane",
        "/api/Pictures/LEVEL_2",
        "/api/tab/one",
        "/api/tab/two",
        "/api/tab/three",
        "/api/later/one",
        "/api/later/two",
        "/api/late-a",
        "/api/late-b",
        "/api/late-c",
    ] {
        assert!(
            urls.iter().any(|u| u == expected),
            "{expected}: {urls:?}\n{messages}"
        );
    }
    assert!(log.contains(r#"POST /api/buy {"amount":"1"}"#), "{log}");
    assert!(!log.contains("/api/wipe"), "destructive button was pressed");
    assert!(
        log.contains(r#"name="picture"; filename="vane.txt""#),
        "{log}"
    );

    let reflected: Vec<&str> = output
        .findings
        .iter()
        .filter(|f| f.name == "Cross-site scripting (reflected)")
        .map(|f| f.url.path())
        .collect();
    assert_eq!(reflected, ["/api/word"], "{messages}");

    let mut dom: Vec<(String, String)> = output
        .findings
        .iter()
        .filter(|f| f.issue_def_id == DOM_XSS)
        .map(|f| {
            (
                f.url[url::Position::BeforePath..].to_string(),
                f.parameter.clone().unwrap_or_default(),
            )
        })
        .collect();
    dom.sort();
    let expected = [
        ("/#/find?q=a", "q"),
        ("/from", "(referrer)"),
        ("/greet", "who"),
        ("/inbox", "(message)"),
        ("/jump", "(fragment)"),
        ("/kept", "(local storage) theme"),
        ("/lang?lang=en", "lang"),
        ("/named", "(window name)"),
        ("/typed-link#/look?term=vane", "term"),
    ]
    .map(|(u, p)| (u.to_string(), p.to_string()));
    assert_eq!(dom, expected, "{messages}");
}

#[tokio::test]
async fn what_the_browser_loads_leaves_room_for_the_forms_it_finds() {
    let Some(mut cfg) = config() else {
        return;
    };
    cfg.execution.crawl_max_pages = 4;
    let (target, log) = site().await;
    let messages = Mutex::new(Vec::new());
    let start = target.join("/crowded").unwrap();
    let output = vane_audit::run_passive_scan(start, cfg, CancellationToken::new(), |m| {
        messages.lock().unwrap().push(m)
    })
    .await
    .unwrap();
    let messages = messages.into_inner().unwrap().join("\n");
    let log = log.lock().unwrap().join("\n");
    assert!(log.contains("POST /api/signup who="), "{log}\n{messages}");
    let plain = |p: &&vane_crawl::CrawledPage| p.exchange.request.url.path().starts_with("/plain/");
    let plain = output.sitemap.pages.iter().filter(plain).count();
    assert!(plain < 6, "the limit still holds: {plain}");
    assert!(
        messages.contains("crawl stopped at its limit"),
        "{messages}"
    );
}

#[tokio::test]
async fn passive_scans_press_nothing_and_memory_is_limited() {
    let Some(mut cfg) = config() else {
        return;
    };
    cfg.selection.light_active = false;
    let (target, log) = site().await;
    let quiet = |_: String| {};
    vane_audit::run_passive_scan(target, cfg.clone(), CancellationToken::new(), quiet)
        .await
        .unwrap();
    let log = log.lock().unwrap().join("\n");
    assert!(log.contains("GET /api/find"), "scripts still run: {log}");
    assert!(!log.contains("POST"), "{log}");

    if cfg!(target_os = "linux") {
        cfg.browser.memory_limit_mb = 20;
        let (target, _) = site().await;
        let messages = Mutex::new(Vec::new());
        vane_audit::run_passive_scan(target, cfg, CancellationToken::new(), |m| {
            messages.lock().unwrap().push(m)
        })
        .await
        .expect("the scan goes on without the browser");
        let messages = messages.into_inner().unwrap().join("\n");
        assert!(messages.contains("more than 20 MB"), "{messages}");
    }
}
