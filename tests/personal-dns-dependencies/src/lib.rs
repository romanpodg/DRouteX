#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
    use hyper::{
        Method, Request, Response, StatusCode,
        body::{Bytes, Incoming},
        header,
        server::conn::{http1, http2},
        service::service_fn,
    };
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::aws_lc_rs::default_provider,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    };
    use std::{convert::Infallible, fs, path::PathBuf, sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    const WIRE: &[u8] =
        b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    const MEDIA: &str = "application/dns-message";
    const LIMIT: Duration = Duration::from_secs(8);

    fn tls(protocol: &[u8]) -> (TlsConnector, TlsAcceptor) {
        let cert_dir = PathBuf::from(std::env::var_os("DROUTEX_QUALIFICATION_CERT_DIR").unwrap());
        let root = CertificateDer::from(fs::read(cert_dir.join("ca.der")).unwrap());
        let certificate = CertificateDer::from(fs::read(cert_dir.join("proxy.der")).unwrap());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            fs::read(cert_dir.join("proxy-key.der")).unwrap(),
        ));
        let mut roots = RootCertStore::empty();
        roots.add(root).unwrap();
        let mut client = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut server = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        if !protocol.is_empty() {
            client.alpn_protocols = vec![protocol.to_vec()];
            server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        (
            TlsConnector::from(Arc::new(client)),
            TlsAcceptor::from(Arc::new(server)),
        )
    }

    async fn reply(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
        let get = request.method() == Method::GET;
        if get {
            assert_eq!(request.uri().path(), "/dns-query");
            assert_eq!(
                request.uri().query(),
                Some("dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE")
            );
        } else {
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.headers()[header::CONTENT_TYPE], MEDIA);
        }
        let (status, body) = match Limited::new(request.into_body(), 64).collect().await {
            Ok(body) => {
                if get {
                    assert!(body.to_bytes().is_empty());
                } else {
                    assert_eq!(body.to_bytes(), WIRE);
                }
                (StatusCode::OK, Bytes::from_static(WIRE))
            }
            Err(error) => {
                assert!(
                    error.is::<LengthLimitError>(),
                    "unexpected body error: {error}"
                );
                (StatusCode::PAYLOAD_TOO_LARGE, Bytes::new())
            }
        };
        let response = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, MEDIA)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Full::new(body))
            .unwrap();
        Ok(response)
    }

    #[tokio::test]
    async fn verified_tls_negotiates_h2_and_bounds_normal_http_requests() {
        timeout(LIMIT, async {
            let (connector, acceptor) = tls(b"h2");
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let server = tokio::spawn(async move {
                let stream = acceptor.accept(server_io).await.unwrap();
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                let _ = http2::Builder::new(TokioExecutor::new())
                    .max_concurrent_streams(4)
                    .max_header_list_size(2048)
                    .serve_connection(TokioIo::new(stream), service_fn(reply))
                    .await;
            });
            let stream = connector
                .connect(ServerName::try_from("proxy.test").unwrap(), client_io)
                .await
                .unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let (mut client, connection) = h2::client::handshake(stream).await.unwrap();
            let driver = tokio::spawn(connection);
            for (bytes, expected) in [
                (WIRE, StatusCode::OK),
                (&[0; 65][..], StatusCode::PAYLOAD_TOO_LARGE),
            ] {
                let request = Request::post("https://proxy.test/dns-query")
                    .header(header::CONTENT_TYPE, MEDIA)
                    .body(())
                    .unwrap();
                client = client.ready().await.unwrap();
                let (response, mut send) = client.send_request(request, false).unwrap();
                send.send_data(Bytes::copy_from_slice(bytes), true).unwrap();
                let mut response = response.await.unwrap();
                assert_eq!(response.status(), expected);
                if expected == StatusCode::OK {
                    assert_eq!(response.headers()[header::CONTENT_TYPE], MEDIA);
                    assert_eq!(response.body_mut().data().await.unwrap().unwrap(), WIRE);
                    assert!(response.body_mut().data().await.is_none());
                }
            }
            let get = Request::get(
                "https://proxy.test/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE",
            )
            .body(())
            .unwrap();
            client = client.ready().await.unwrap();
            let (response, unused_body) = client.send_request(get, true).unwrap();
            let mut response = response.await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.body_mut().data().await.unwrap().unwrap(), WIRE);
            assert!(response.body_mut().data().await.is_none());
            drop(unused_body);
            assert_eq!(client.current_max_send_streams(), 4);
            drop(client);
            driver.abort();
            assert!(driver.await.unwrap_err().is_cancelled());
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn verified_tls_keeps_http1_interoperability() {
        timeout(LIMIT, async {
            let (connector, acceptor) = tls(b"http/1.1");
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let server = tokio::spawn(async move {
                let stream = acceptor.accept(server_io).await.unwrap();
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
                http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service_fn(reply))
                    .await
                    .unwrap();
            });
            let mut stream = connector
                .connect(ServerName::try_from("proxy.test").unwrap(), client_io)
                .await
                .unwrap();
            let request = format!("POST /dns-query HTTP/1.1\r\nHost: proxy.test\r\nContent-Type: {MEDIA}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", WIRE.len());
            stream.write_all(request.as_bytes()).await.unwrap();
            stream.write_all(WIRE).await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert!(response.ends_with(WIRE));
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tls_carries_dot_frames_and_rejects_an_unmatched_name() {
        timeout(LIMIT, async {
            let (connector, acceptor) = tls(b"");
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let bad_acceptor = acceptor.clone();
            let bad_server =
                tokio::spawn(async move { bad_acceptor.accept(server_io).await.is_err() });
            let bad = connector.connect(ServerName::try_from("different.test").unwrap(), client_io);
            assert!(bad.await.is_err());
            assert!(bad_server.await.unwrap());

            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let server = tokio::spawn(async move {
                let mut stream = acceptor.accept(server_io).await.unwrap();
                assert_eq!(stream.get_ref().1.server_name(), Some("proxy.test"));
                assert!(stream.get_ref().1.alpn_protocol().is_none());
                let length = usize::from(stream.read_u16().await.unwrap());
                assert_eq!(length, WIRE.len());
                let mut datagram = [0; WIRE.len()];
                stream.read_exact(&mut datagram).await.unwrap();
                assert_eq!(datagram, WIRE);
                datagram[2] |= 0x80;
                stream
                    .write_u16(u16::try_from(length).unwrap())
                    .await
                    .unwrap();
                stream.write_all(&datagram).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let mut stream = connector
                .connect(ServerName::try_from("proxy.test").unwrap(), client_io)
                .await
                .unwrap();
            stream
                .write_u16(u16::try_from(WIRE.len()).unwrap())
                .await
                .unwrap();
            stream.write_all(WIRE).await.unwrap();
            assert_eq!(usize::from(stream.read_u16().await.unwrap()), WIRE.len());
            let mut response = [0; WIRE.len()];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(response[2] & 0x80, 0x80);
            assert_eq!(&response[3..], &WIRE[3..]);
            server.await.unwrap();
        })
        .await
        .unwrap();
    }
}
