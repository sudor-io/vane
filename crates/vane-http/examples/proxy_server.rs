//! Proxy-chaining demo fixture for Vane: a Basic-auth HTTP forward/CONNECT
//! proxy plus HTTP and HTTPS reflected-XSS origins.
//!
//! Usage: cargo run -p vane-http --example proxy_server -- [proxy_port] [http_port] [https_port] [certs_dir]

use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper::{Request, Response, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const EXPECTED_AUTH: &str = "Basic ZGVtbzpkZW1v"; // demo:demo

async fn handle(req: Request<hyper::body::Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let version = format!("{:?}", req.version());
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let (status, body) = match path.as_str() {
        "/" => (
            200,
            "<html><a href='/vuln?q=hello'>vuln</a></html>".to_string(),
        ),
        "/vuln" => {
            let mut q = String::new();
            for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                if key == "q" {
                    q = value.into_owned();
                }
            }
            (200, format!("<html><p>{q}</p></html>"))
        }
        _ => (404, "not found".to_string()),
    };
    Ok(Response::builder()
        .status(status)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-length", body.len().to_string())
        .header("x-served-protocol", version)
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

async fn serve_tls(stream: tokio_rustls::server::TlsStream<TcpStream>) {
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service_fn(handle))
        .await;
}

async fn serve_http(stream: TcpStream) {
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service_fn(handle))
        .await;
}

fn build_tls(certs_dir: &Path) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };

    std::fs::create_dir_all(certs_dir)?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "vane proxy demo CA");
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::CrlSign,
    ];
    let ca_key = KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    std::fs::write(certs_dir.join("ca.pem"), ca_cert.pem())?;
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let mut server_params = CertificateParams::new(vec!["127.0.0.1".to_string()])?;
    server_params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    server_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    server_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let server_key = KeyPair::generate()?;
    let server_cert = server_params.signed_by(&server_key, &ca_issuer)?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der()));

    #[allow(deprecated)] // ring avoids a C/cmake toolchain build; PQ KEX is not needed here
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![server_cert.der().clone()], key)?;
    // The proxy-tunneled HTTPS demo serves HTTP/1.1 inside the CONNECT tunnel.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Read an HTTP/1.x request head and its `Content-Length` body.
async fn read_request(stream: &mut tokio::net::TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok((String::new(), Vec::new()));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request head too large",
            ));
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok((head, body))
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

async fn serve_proxy_connection(mut client: TcpStream) -> std::io::Result<()> {
    let (head, body) = read_request(&mut client).await?;
    if head.is_empty() {
        return Ok(());
    }
    let mut first_line = head.lines().next().unwrap_or("").split_whitespace();
    let method = first_line.next().unwrap_or("").to_string();
    let target = first_line.next().unwrap_or("").to_string();
    let version = first_line.next().unwrap_or("HTTP/1.1").to_string();
    let auth_ok = header_value(&head, "proxy-authorization") == Some(EXPECTED_AUTH);
    println!(
        "[proxy] {method} {target} proxy-auth={}",
        if auth_ok { "ok" } else { "missing-or-wrong" }
    );

    if !auth_ok {
        let response = "HTTP/1.1 407 Proxy Authentication Required\r\n\
Proxy-Authenticate: Basic realm=\"vane-proxy-demo\"\r\n\
Content-Length: 0\r\nConnection: close\r\n\r\n";
        client.write_all(response.as_bytes()).await?;
        let _ = client.shutdown().await;
        return Ok(());
    }

    if method == "CONNECT" {
        let Some((host, port)) = target.rsplit_once(':') else {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        };
        let Ok(port) = port.parse::<u16>() else {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        match TcpStream::connect((host, port)).await {
            Ok(mut upstream) => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                client.flush().await?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(_) => {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }
        return Ok(());
    }

    let Ok(uri) = target.parse::<Uri>() else {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    };
    let Some(host) = uri.host() else {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    };
    let port = uri.port_u16().unwrap_or(80);
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let mut upstream = match TcpStream::connect((host, port)).await {
        Ok(stream) => stream,
        Err(_) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
    };
    let mut forwarded = format!("{method} {path} {version}\r\n");
    for line in head.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        if matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "proxy-authorization" | "proxy-connection" | "connection"
        ) {
            continue;
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("Connection: close\r\n\r\n");
    upstream.write_all(forwarded.as_bytes()).await?;
    if !body.is_empty() {
        upstream.write_all(&body).await?;
    }
    upstream.flush().await?;
    let mut response = Vec::new();
    upstream.read_to_end(&mut response).await?;
    client.write_all(&response).await?;
    let _ = client.shutdown().await;
    Ok(())
}

async fn accept_loop<F, Fut>(listener: TcpListener, handler: F)
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let handler = Arc::new(handler);
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let handler = Arc::clone(&handler);
        tokio::spawn(async move { handler(stream).await });
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let proxy_port: u16 = match args.next() {
        Some(raw) => raw.parse()?,
        None => 18202,
    };
    let http_port: u16 = match args.next() {
        Some(raw) => raw.parse()?,
        None => 18200,
    };
    let https_port: u16 = match args.next() {
        Some(raw) => raw.parse()?,
        None => 18201,
    };
    let certs_dir = PathBuf::from(
        args.next()
            .unwrap_or_else(|| "/tmp/vane-proxy-demo-certs".into()),
    );

    let acceptor = Arc::new(build_tls(&certs_dir)?);
    let proxy_listener = TcpListener::bind(("127.0.0.1", proxy_port)).await?;
    let http_listener = TcpListener::bind(("127.0.0.1", http_port)).await?;
    let https_listener = TcpListener::bind(("127.0.0.1", https_port)).await?;

    println!("Proxy-chaining demo (reflected XSS on /vuln?q=hello)");
    println!("  proxy (Basic demo:demo): http://demo:demo@127.0.0.1:{proxy_port}");
    println!("  HTTP origin:             http://127.0.0.1:{http_port}/");
    println!("  HTTPS origin:            https://127.0.0.1:{https_port}/");
    println!(
        "  CA cert:                 {}",
        certs_dir.join("ca.pem").display()
    );

    let proxy_task = tokio::spawn(accept_loop(proxy_listener, |stream| async move {
        let _ = serve_proxy_connection(stream).await;
    }));
    let http_task = tokio::spawn(accept_loop(http_listener, serve_http));
    let https_task = tokio::spawn(accept_loop(https_listener, move |stream| {
        let acceptor = acceptor.clone();
        async move {
            if let Ok(tls) = acceptor.accept(stream).await {
                serve_tls(tls).await;
            }
        }
    }));

    tokio::signal::ctrl_c().await?;
    proxy_task.abort();
    http_task.abort();
    https_task.abort();
    Ok(())
}
