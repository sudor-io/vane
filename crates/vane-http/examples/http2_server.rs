//! HTTP/2 demo target for Vane: HTTPS with ALPN (h2 / http/1.1) plus a
//! cleartext h2c listener, both serving a small reflected-XSS fixture.
//!
//! Usage: cargo run -p vane-http --example http2_server -- [https_port] [h2c_port] [certs_dir]

use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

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

async fn serve_tls(stream: TlsStream<TcpStream>) {
    let negotiated_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    if negotiated_h2 {
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service_fn(handle))
            .await;
    } else {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service_fn(handle))
            .await;
    }
}

async fn serve_h2c(stream: TcpStream) {
    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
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
        .push(DnType::CommonName, "vane http2 demo CA");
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
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let https_port: u16 = match args.next() {
        Some(raw) => raw.parse()?,
        None => 18098,
    };
    let h2c_port: u16 = match args.next() {
        Some(raw) => raw.parse()?,
        None => 18097,
    };
    let certs_dir = PathBuf::from(
        args.next()
            .unwrap_or_else(|| "/tmp/vane-http2-demo-certs".into()),
    );

    let acceptor = Arc::new(build_tls(&certs_dir)?);
    let tls_listener = TcpListener::bind(("127.0.0.1", https_port)).await?;
    let h2c_listener = TcpListener::bind(("127.0.0.1", h2c_port)).await?;

    println!("HTTP/2 demo target (reflected XSS on /vuln?q=hello)");
    println!("  HTTPS ALPN h2/http1.1: https://127.0.0.1:{https_port}/");
    println!("  cleartext h2c:         http://127.0.0.1:{h2c_port}/");
    println!(
        "  CA cert:               {}",
        certs_dir.join("ca.pem").display()
    );

    let tls_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = tls_listener.accept().await else {
                continue;
            };
            let acceptor = Arc::clone(&acceptor);
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(tcp).await {
                    serve_tls(stream).await;
                }
            });
        }
    });
    let h2c_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = h2c_listener.accept().await else {
                continue;
            };
            tokio::spawn(async move { serve_h2c(tcp).await });
        }
    });

    tokio::signal::ctrl_c().await?;
    tls_task.abort();
    h2c_task.abort();
    Ok(())
}
