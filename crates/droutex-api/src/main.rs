use droutex_api::{ManagementConfig, serve_management};
use std::{env, error::Error, ffi::OsString, path::PathBuf, process::ExitCode};

const USAGE: &str = "usage: droutex-api serve LISTEN ORIGIN STORAGE BACKUP_ROOT KEYRING CERT_DER KEY_PKCS8_DER [CLAIM_FILE]";

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = run().await {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<OsString> = env::args_os().skip(1).take(10).collect();
    let [
        command,
        listen,
        origin,
        storage,
        backup,
        keyring,
        certificate,
        key,
        rest @ ..,
    ] = args.as_slice()
    else {
        return Err(USAGE.into());
    };
    if command != "serve" || rest.len() > 1 {
        return Err(USAGE.into());
    }
    let config = ManagementConfig {
        listen: listen.to_str().ok_or(USAGE)?.parse().map_err(|_| USAGE)?,
        origin: origin.to_str().ok_or(USAGE)?.to_owned(),
        storage: PathBuf::from(storage),
        backup_root: PathBuf::from(backup),
        keyring: PathBuf::from(keyring),
        certificate: PathBuf::from(certificate),
        private_key: PathBuf::from(key),
        bootstrap_claim: rest.first().map(PathBuf::from),
    };
    serve_management(config, shutdown()).await?;
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = term.recv() => (),
            _ = tokio::signal::ctrl_c() => (),
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}
