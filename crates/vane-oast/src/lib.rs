//! vane-oast — self-hosted out-of-band listener, payload minter, and correlator.
//!
//! Two catch-alls run on ephemeral loopback ports by default:
//! - a UDP DNS server that records every queried `<payload-id>.<zone>` name;
//! - a TCP HTTP server that records the request line and `Host` of every
//!   callback.
//!
//! Payload ids are short hex labels, so a callback is attributable to exactly
//! one minted payload even when many probes are in flight. The listener is
//! deliberately dependency-free at the wire level (no DNS crate): we only need
//! to parse the question section and answer `NOERROR`, which is a handful of
//! bytes and keeps the trust boundary small.
//!
//! For remote targets, set `OastConfig::advertised_host` to an address the
//! target can reach; payload URLs then carry the id in the hostname. With the
//! default loopback binding the id travels in the HTTP path instead, which is
//! what local fixtures and tests use.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use vane_core::issue::OastInteraction;
use vane_core::oast::{Oast, OastPayload, OastSpec};
use vane_core::OastConfig;

#[derive(Debug, Clone)]
struct Recorded {
    interaction: OastInteraction,
}

#[derive(Default)]
struct Store {
    interactions: Vec<Recorded>,
    /// payload id → binding metadata
    specs: HashMap<String, OastSpec>,
    /// ids already surfaced to a check (in-flight) or to late correlation.
    reported: HashSet<String>,
}

struct Inner {
    zone: String,
    advertised: Option<String>,
    loopback_host: String,
    http_port: u16,
    wait: Duration,
    store: Mutex<Store>,
}

impl Inner {
    fn record(&self, id: &str, protocol: &str, remote: String, detail: String) {
        // Recursive resolvers may randomise label case (DNS 0x20); ids are
        // lowercase hex.
        let id_lower = id.to_ascii_lowercase();
        let id = id_lower.as_str();
        if !is_payload_id(id) {
            return;
        }
        let mut store = self.store.lock().unwrap();
        if !store.specs.contains_key(id) {
            return; // background noise / unrelated traffic
        }
        store.interactions.push(Recorded {
            interaction: OastInteraction {
                payload_id: id.to_string(),
                protocol: protocol.to_string(),
                remote,
                detail,
                at: SystemTime::now(),
            },
        });
    }

    fn poll_ids(&self, ids: &[String]) -> Vec<(String, Vec<OastInteraction>)> {
        let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut store = self.store.lock().unwrap();
        let mut by_id: Vec<(String, Vec<OastInteraction>)> = Vec::new();
        for rec in &store.interactions {
            let i = &rec.interaction;
            if wanted.contains(i.payload_id.as_str()) && !store.reported.contains(&i.payload_id) {
                match by_id.iter_mut().find(|(id, _)| id == &i.payload_id) {
                    Some((_, ints)) => ints.push(i.clone()),
                    None => by_id.push((i.payload_id.clone(), vec![i.clone()])),
                }
            }
        }
        for (id, _) in &by_id {
            store.reported.insert(id.clone());
        }
        by_id
    }
}

/// A running OAST listener. Cheap to clone (shared state).
#[derive(Clone)]
pub struct OastServer {
    inner: Arc<Inner>,
    dns_addr: SocketAddr,
    http_addr: SocketAddr,
}

impl OastServer {
    /// Bind the DNS and HTTP catch-alls and start their background loops.
    pub async fn start(cfg: &OastConfig) -> anyhow::Result<Self> {
        let dns = UdpSocket::bind(&cfg.dns_bind).await?;
        let http = TcpListener::bind(&cfg.http_bind).await?;
        let dns_addr = dns.local_addr()?;
        let http_addr = http.local_addr()?;

        let advertised = cfg
            .advertised_host
            .as_ref()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty());

        let inner = Arc::new(Inner {
            zone: cfg.zone.trim().trim_matches('.').to_string(),
            advertised,
            loopback_host: if http_addr.ip().is_unspecified() {
                "127.0.0.1".to_string()
            } else {
                http_addr.ip().to_string()
            },
            http_port: http_addr.port(),
            wait: Duration::from_millis(cfg.wait_ms),
            store: Mutex::new(Store::default()),
        });

        tokio::spawn(dns_loop(dns, inner.clone()));
        tokio::spawn(http_loop(http, inner.clone()));
        tracing::info!(
            dns = %dns_addr,
            http = %http_addr,
            zone = %inner.zone,
            "OAST listener started"
        );
        Ok(Self {
            inner,
            dns_addr,
            http_addr,
        })
    }

    pub fn dns_addr(&self) -> SocketAddr {
        self.dns_addr
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn zone(&self) -> &str {
        &self.inner.zone
    }

    /// Snapshot of every interaction seen so far (debug/tests).
    pub fn interactions(&self) -> Vec<OastInteraction> {
        self.inner
            .store
            .lock()
            .unwrap()
            .interactions
            .iter()
            .map(|r| r.interaction.clone())
            .collect()
    }
}

impl Oast for OastServer {
    fn mint(&self, spec: OastSpec) -> OastPayload {
        // 128 bits from the OS CSPRNG: ids are unguessable, so a third party
        // (link previewer, URL scanner, attacker) cannot forge a callback for
        // a payload it has not seen, and concurrent probes never collide.
        let id = random_payload_id();
        let domain = format!("{id}.{}", self.inner.zone);

        let (url, authority) = match &self.inner.advertised {
            // A literal IP cannot carry the id in a hostname (there is no
            // DNS zone to resolve `<id>.<zone>`), so the id travels in the
            // path, exactly like loopback mode.
            Some(host) if advertised_is_ip(host) => {
                let (bare, port) =
                    split_host_port(host).unwrap_or((host.as_str(), self.inner.http_port));
                let authority = format!("{bare}:{port}");
                (format!("http://{authority}/{id}"), authority)
            }
            Some(host) => {
                let (_, port) =
                    split_host_port(host).unwrap_or((host.as_str(), self.inner.http_port));
                (
                    format!("http://{domain}:{port}/"),
                    format!("{domain}:{port}"),
                )
            }
            None => (
                format!(
                    "http://{}:{}/{id}",
                    self.inner.loopback_host, self.inner.http_port
                ),
                format!("{}:{}", self.inner.loopback_host, self.inner.http_port),
            ),
        };

        let payload = OastPayload {
            id: id.clone(),
            domain,
            url,
            authority,
        };
        self.inner.store.lock().unwrap().specs.insert(id, spec);
        payload
    }

    fn timeout(&self) -> Duration {
        self.inner.wait
    }

    fn wait_any<'a>(
        &'a self,
        ids: &'a [String],
        timeout: Duration,
    ) -> vane_core::oast::OastWaitFuture<'a> {
        Box::pin(async move {
            let deadline = Instant::now() + timeout;
            loop {
                let found = self.inner.poll_ids(ids);
                if !found.is_empty() || Instant::now() >= deadline {
                    return found;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    }

    fn late_interactions(&self) -> Vec<(OastSpec, Vec<OastInteraction>)> {
        let mut store = self.inner.store.lock().unwrap();
        let ids: Vec<String> = store.specs.keys().cloned().collect();
        let mut out: Vec<(OastSpec, Vec<OastInteraction>)> = Vec::new();
        for id in ids {
            if store.reported.contains(&id) {
                continue;
            }
            let ints: Vec<OastInteraction> = store
                .interactions
                .iter()
                .filter(|r| r.interaction.payload_id == id)
                .map(|r| r.interaction.clone())
                .collect();
            if ints.is_empty() {
                continue;
            }
            if let Some(spec) = store.specs.get(&id) {
                out.push((spec.clone(), ints));
                store.reported.insert(id);
            }
        }
        out
    }
}

fn split_host_port(host: &str) -> Option<(&str, u16)> {
    let (h, p) = host.rsplit_once(':')?;
    let port = p.parse::<u16>().ok()?;
    Some((h, port))
}

/// Length of a payload id in hex characters (128 bits).
const PAYLOAD_ID_LEN: usize = 32;

fn is_payload_id(s: &str) -> bool {
    s.len() == PAYLOAD_ID_LEN && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn random_payload_id() -> String {
    let mut bytes = [0u8; PAYLOAD_ID_LEN / 2];
    getrandom::getrandom(&mut bytes).expect("OS random number generator available");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// True when the advertised host (optionally `host:port`) is an IP literal.
fn advertised_is_ip(host: &str) -> bool {
    let bare = split_host_port(host).map(|(h, _)| h).unwrap_or(host);
    let bare = bare.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>().is_ok()
}

// ------------------------------------------------------------------- DNS

async fn dns_loop(socket: UdpSocket, inner: Arc<Inner>) {
    let mut buf = [0u8; 512];
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        let msg = &buf[..n];
        let Some((qname, qend)) = parse_question(msg) else {
            continue;
        };
        if let Some(label) = first_label(&qname) {
            inner.record(label, "dns", peer.ip().to_string(), qname.clone());
        }
        let response = noerror_response(msg, qend);
        let _ = socket.send_to(&response, peer).await;
    }
}

/// Parse the QNAME and return it plus the offset just past QTYPE/QCLASS.
fn parse_question(msg: &[u8]) -> Option<(String, usize)> {
    if msg.len() < 12 {
        return None;
    }
    let mut pos = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None; // compression pointers are not valid in questions
        }
        let end = pos.checked_add(len)?;
        if end > msg.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&msg[pos..end]).into_owned());
        pos = end;
    }
    // QTYPE + QCLASS
    let qend = pos.checked_add(4)?;
    if qend > msg.len() {
        return None;
    }
    Some((labels.join("."), qend))
}

fn first_label(qname: &str) -> Option<&str> {
    qname.split('.').next().filter(|l| !l.is_empty())
}

fn noerror_response(query: &[u8], qend: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend + 4);
    out.extend_from_slice(&query[0..2]); // transaction id
    out.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
    out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    out.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    out.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    out.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    out.extend_from_slice(&query[12..qend]);
    out
}

/// Build a single-question A query. Exposed for fixtures/tests that need to
/// simulate a vulnerable resolver without a full DNS dependency.
pub fn build_dns_query(name: &str, txid: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // flags: RD
    out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&[0x00, 0x01]); // A
    out.extend_from_slice(&[0x00, 0x01]); // IN
    out
}

// ------------------------------------------------------------------ HTTP

async fn http_loop(listener: TcpListener, inner: Arc<Inner>) {
    loop {
        let Ok((mut stream, peer)) = listener.accept().await else {
            continue;
        };
        let inner = inner.clone();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(2048);
            let read = tokio::time::timeout(
                Duration::from_secs(2),
                read_until_headers(&mut stream, &mut buf),
            )
            .await;
            if !matches!(read, Ok(Ok(_))) {
                return;
            }
            let head = String::from_utf8_lossy(&buf);
            let method = head.split_whitespace().next().unwrap_or("GET");
            let path = head.split_whitespace().nth(1).unwrap_or("/");
            let host = header_value(&head, "host").unwrap_or_default();

            let id = path_payload_id(path)
                .or_else(|| first_label(&host).map(str::to_string))
                .unwrap_or_default();
            inner.record(
                &id,
                "http",
                peer.ip().to_string(),
                format!("{method} {path}"),
            );

            let body = b"ok";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.write_all(body).await;
            let _ = stream.shutdown().await;
        });
    }
}

async fn read_until_headers(
    stream: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> std::io::Result<usize> {
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(buf.len());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16 * 1024 {
            return Ok(buf.len());
        }
    }
}

fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

fn path_payload_id(path: &str) -> Option<String> {
    let seg = path.trim_start_matches('/').split(['/', '?']).next()?;
    is_payload_id(seg).then(|| seg.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> OastConfig {
        OastConfig {
            enabled: true,
            wait_ms: 400,
            ..Default::default()
        }
    }

    fn spec() -> OastSpec {
        OastSpec {
            issue_def_id: 3146256,
            url: "http://t.test/ssrf?url=x".into(),
            parameter: Some("url".into()),
            detail: "SSRF probe".into(),
        }
    }

    #[tokio::test]
    async fn dns_callback_is_recorded_and_answered() {
        let server = OastServer::start(&cfg()).await.unwrap();
        let payload = server.mint(spec());
        assert!(payload.domain.starts_with(&payload.id));
        assert!(is_payload_id(&payload.id));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server.dns_addr()).await.unwrap();
        client
            .send(&build_dns_query(&payload.domain, 0x1234))
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(1), client.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..2], &0x1234u16.to_be_bytes(), "txid echoed");
        assert!(n >= 12);

        let hits = server
            .wait_any(
                std::slice::from_ref(&payload.id),
                Duration::from_millis(500),
            )
            .await;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1[0].protocol, "dns");
        assert_eq!(hits[0].1[0].detail, payload.domain);
    }

    #[tokio::test]
    async fn http_callback_is_recorded() {
        let server = OastServer::start(&cfg()).await.unwrap();
        let payload = server.mint(spec());
        // Loopback payloads carry the id in the path.
        let path = payload.url.rsplit('/').next().unwrap().to_string();
        assert_eq!(path, payload.id);

        let mut stream = tokio::net::TcpStream::connect(server.http_addr())
            .await
            .unwrap();
        let req = format!(
            "GET /{} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            payload.id
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));

        let hits = server
            .wait_any(
                std::slice::from_ref(&payload.id),
                Duration::from_millis(500),
            )
            .await;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1[0].protocol, "http");
        assert!(hits[0].1[0].detail.contains("GET /"));
    }

    #[tokio::test]
    async fn late_interactions_survive_the_wait_window() {
        let server = OastServer::start(&cfg()).await.unwrap();
        let payload = server.mint(spec());

        // No callback yet: waiting returns nothing.
        let none = server
            .wait_any(std::slice::from_ref(&payload.id), Duration::from_millis(50))
            .await;
        assert!(none.is_empty());

        // Callback arrives after the check gave up.
        let mut stream = tokio::net::TcpStream::connect(server.http_addr())
            .await
            .unwrap();
        stream
            .write_all(format!("GET /{} HTTP/1.1\r\nHost: x\r\n\r\n", payload.id).as_bytes())
            .await
            .unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();

        let late = server.late_interactions();
        assert_eq!(late.len(), 1);
        assert_eq!(late[0].0.issue_def_id, 3146256);
        assert_eq!(late[0].1[0].payload_id, payload.id);
        // And it is only reported once.
        assert!(server.late_interactions().is_empty());
    }

    #[tokio::test]
    async fn payloads_are_unique_and_domain_shaped() {
        let server = OastServer::start(&cfg()).await.unwrap();
        let a = server.mint(spec());
        let b = server.mint(spec());
        assert_ne!(a.id, b.id);
        assert!(a.domain.ends_with(".oast.vane.test"));
        assert!(a.url.starts_with("http://127.0.0.1:"));
    }

    #[test]
    fn dns_query_roundtrip_parses() {
        let q = build_dns_query("abcd1234ef01.oast.vane.test", 7);
        let (name, qend) = parse_question(&q).unwrap();
        assert_eq!(name, "abcd1234ef01.oast.vane.test");
        assert_eq!(qend, q.len());
        let resp = noerror_response(&q, qend);
        assert_eq!(&resp[..2], &[0x00, 0x07]);
        assert_eq!(&resp[2..4], &[0x81, 0x80]);
    }
}

#[cfg(test)]
mod id_tests {
    use super::*;

    #[test]
    fn ids_are_128_bit_random_hex() {
        let a = random_payload_id();
        let b = random_payload_id();
        assert_eq!(a.len(), 32);
        assert!(is_payload_id(&a));
        assert_ne!(a, b);
    }

    #[test]
    fn ip_advertised_hosts_are_detected() {
        assert!(advertised_is_ip("203.0.113.7"));
        assert!(advertised_is_ip("203.0.113.7:8080"));
        assert!(advertised_is_ip("[2001:db8::1]:8080"));
        assert!(!advertised_is_ip("oast.example.com"));
        assert!(!advertised_is_ip("oast.example.com:8080"));
    }
}
