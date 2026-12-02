use crate::auth::{Auth, router};
use axum::{
    Router,
    http::{HeaderValue, Uri},
};
use droutex_security::{Keyring, MAX_SECRET_BYTES, SecretBytes, sha256};
use droutex_storage::Storage;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use std::{
    error::Error, fmt, fs::File, future::Future, io::Read, net::SocketAddr, path::PathBuf,
    sync::Arc, time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

/// Inputs come from trusted service configuration. The certificate is DER and
/// the private key is PKCS#8 DER. Paths refer to the unprivileged service account.
pub struct ManagementConfig {
    pub listen: SocketAddr,
    pub origin: String,
    pub storage: PathBuf,
    pub backup_root: PathBuf,
    pub keyring: PathBuf,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    /// Optional protected file containing exactly 32 random bytes.
    pub bootstrap_claim: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementError {
    InvalidBinding,
    CredentialsUnavailable,
    BootstrapClaimRequired,
    StorageUnavailable,
    ListenerUnavailable,
}

impl fmt::Display for ManagementError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidBinding => "invalid private management binding or HTTPS origin",
            Self::CredentialsUnavailable => "management credentials unavailable",
            Self::BootstrapClaimRequired => {
                "uninitialized management service requires a setup claim"
            }
            Self::StorageUnavailable => "management storage unavailable",
            Self::ListenerUnavailable => "management listener unavailable",
        })
    }
}

impl Error for ManagementError {}

/// Serve the management API on a dedicated unprivileged loopback socket.
/// A caller can forward the port through its existing authenticated management link.
pub async fn serve_management(
    config: ManagementConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ManagementError> {
    let (origin, host) = binding(&config)?;
    let storage = Storage::open(config.storage.clone())
        .await
        .map_err(|_| ManagementError::StorageUnavailable)?;
    let result = start(config, &storage, origin, host, shutdown).await;
    let closed = storage
        .close()
        .await
        .map_err(|_| ManagementError::StorageUnavailable);
    result.and(closed)
}

async fn start(
    config: ManagementConfig,
    storage: &Storage,
    origin: HeaderValue,
    host: HeaderValue,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ManagementError> {
    let repository = storage.repository();
    let open = repository
        .management_setup_open()
        .await
        .map_err(|_| ManagementError::StorageUnavailable)?;
    let listen = config.listen;
    let (tls, keyring, claim) = tokio::task::spawn_blocking(move || credentials(config, open))
        .await
        .map_err(|_| ManagementError::CredentialsUnavailable)??;
    let auth = Auth::new(repository, keyring, claim)
        .map_err(|_| ManagementError::CredentialsUnavailable)?;
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|_| ManagementError::ListenerUnavailable)?;
    run(listener, tls, router(auth, origin, host), shutdown).await
}

fn binding(config: &ManagementConfig) -> Result<(HeaderValue, HeaderValue), ManagementError> {
    let invalid = ManagementError::InvalidBinding;
    if !config.listen.ip().is_loopback() || config.listen.port() < 1024 {
        return Err(invalid);
    }
    let uri: Uri = config.origin.parse().map_err(|_| invalid)?;
    let authority = uri.authority().ok_or(invalid)?;
    if uri.scheme_str() != Some("https")
        || authority.as_str().contains('@')
        || authority.port_u16() != Some(config.listen.port())
        || uri
            .path_and_query()
            .is_some_and(|path| path.as_str() != "/")
        || config.origin != format!("https://{authority}")
    {
        return Err(invalid);
    }
    Ok((
        HeaderValue::try_from(&config.origin).map_err(|_| invalid)?,
        HeaderValue::try_from(authority.as_str()).map_err(|_| invalid)?,
    ))
}

fn credentials(
    config: ManagementConfig,
    setup_open: bool,
) -> Result<(TlsAcceptor, Keyring, Option<[u8; 32]>), ManagementError> {
    let unavailable = ManagementError::CredentialsUnavailable;
    let keyring = Keyring::load_file(&config.keyring, &config.storage, &config.backup_root)
        .map_err(|_| unavailable)?;
    let mut certificate = Vec::new();
    File::open(config.certificate)
        .map_err(|_| unavailable)?
        .take((MAX_SECRET_BYTES + 1) as u64)
        .read_to_end(&mut certificate)
        .map_err(|_| unavailable)?;
    if certificate.is_empty() || certificate.len() > MAX_SECRET_BYTES {
        return Err(unavailable);
    }
    let key = SecretBytes::load_file(&config.private_key, &config.storage, &config.backup_root)
        .map_err(|_| unavailable)?;
    let tls = tls_config(certificate, key.expose_secret().to_vec())?;
    let claim = if setup_open {
        let path = config
            .bootstrap_claim
            .ok_or(ManagementError::BootstrapClaimRequired)?;
        let claim = SecretBytes::load_file(&path, &config.storage, &config.backup_root)
            .map_err(|_| unavailable)?;
        if claim.expose_secret().len() != 32 {
            return Err(unavailable);
        }
        Some(sha256(claim.expose_secret()))
    } else {
        None
    };
    Ok((tls, keyring, claim))
}

fn tls_config(certificate: Vec<u8>, key: Vec<u8>) -> Result<TlsAcceptor, ManagementError> {
    let mut server = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| ManagementError::CredentialsUnavailable)?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(certificate)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    )
    .map_err(|_| ManagementError::CredentialsUnavailable)?;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server)))
}

async fn run(
    listener: TcpListener,
    tls: TlsAcceptor,
    app: Router,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ManagementError> {
    let mut connections = JoinSet::new();
    let result = accept_connections(&listener, &tls, &app, &mut connections, shutdown).await;
    drop(listener);
    connections.shutdown().await;
    result
}

async fn accept_connections(
    listener: &TcpListener,
    tls: &TlsAcceptor,
    app: &Router,
    connections: &mut JoinSet<()>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ManagementError> {
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => return Ok(()),
            Some(completed) = connections.join_next(), if !connections.is_empty() => {
                completed.map_err(|_| ManagementError::ListenerUnavailable)?;
            }
            accepted = listener.accept(), if connections.len() < 32 => {
                let (stream, peer) = accepted.map_err(|_| ManagementError::ListenerUnavailable)?;
                connections.spawn(serve_connection(stream, peer, tls.clone(), app.clone()));
            }
        }
    }
}

async fn serve_connection(stream: TcpStream, peer: SocketAddr, tls: TlsAcceptor, app: Router) {
    if !peer.ip().is_loopback() {
        return;
    }
    let Ok(Ok(stream)) = timeout(Duration::from_secs(4), tls.accept(stream)).await else {
        return;
    };
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .max_headers(40)
        .max_buf_size(8192);
    let io = TokioIo::new(stream);
    let service = TowerToHyperService::new(app);
    let _ = timeout(Duration::from_secs(60), http.serve_connection(io, service)).await;
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests;
