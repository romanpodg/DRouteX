use super::*;
use axum::routing::post;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::process::Command;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::oneshot,
};
use tokio_rustls::TlsConnector;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "droutex-management-tls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt};
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn openssl(&self, arguments: &[&str]) {
        let output = Command::new("openssl")
            .current_dir(&self.0)
            .args(arguments)
            .output()
            .unwrap();
        assert!(output.status.success());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[tokio::test]
async fn privately_bound_http_requires_verified_tls() {
    let dir = Fixture::new();
    dir.openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost",
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-outform",
        "DER",
        "-out",
        "cert.der",
        "-keyout",
        "key.pem",
        "-days",
        "1",
    ]);
    dir.openssl(&[
        "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-outform", "DER", "-out", "key.der",
    ]);

    let cert = std::fs::read(dir.0.join("cert.der")).unwrap();
    let key = std::fs::read(dir.0.join("key.der")).unwrap();
    let tls = tls_config(cert.clone(), key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert)).unwrap();
    let client = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route("/management-test", post(|| async { "verified" }));
    let (stop, shutdown) = oneshot::channel();
    let running = tokio::spawn(run(listener, tls, app, async {
        let _ = shutdown.await;
    }));

    let socket = TcpStream::connect(address).await.unwrap();
    let wrong = connector
        .connect(ServerName::try_from("different.test").unwrap(), socket)
        .await;
    assert!(wrong.is_err());

    let request = b"POST /management-test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    let mut plain = TcpStream::connect(address).await.unwrap();
    plain.write_all(request).await.unwrap();
    let mut refusal = [0; 16];
    if let Ok(Ok(count)) = timeout(Duration::from_secs(5), plain.read(&mut refusal)).await {
        assert!(!refusal[..count].starts_with(b"HTTP/"));
    }

    let socket = TcpStream::connect(address).await.unwrap();
    let mut socket = connector
        .connect(ServerName::try_from("localhost").unwrap(), socket)
        .await
        .unwrap();
    socket.write_all(request).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.ends_with("verified"));

    stop.send(()).unwrap();
    running.await.unwrap().unwrap();
}
