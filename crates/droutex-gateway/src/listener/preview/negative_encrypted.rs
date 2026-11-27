//! Manual Linux validation with real TLS over the existing loopback dial fixture.
use super::*;
use std::process::Stdio;
use tokio::{
    io::{AsyncBufReadExt, BufReader, Lines},
    process::{Child, ChildStdout, Command},
};

const PEER_CODE: &str = include_str!("negative_tls_peer.py");

async fn line(output: &mut Lines<BufReader<ChildStdout>>) -> String {
    timeout(WAIT, output.next_line())
        .await
        .expect("TLS peer response timed out")
        .unwrap()
        .expect("TLS peer closed its control stream")
}

async fn start(mode: &str, policy: Policy) -> (Child, Lines<BufReader<ChildStdout>>, Fixture) {
    let mut tls = Command::new("python3")
        .args(["-u", "-c", PEER_CODE, mode])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start Python TLS peer");
    let mut output = BufReader::new(tls.stdout.take().unwrap()).lines();
    let port = line(&mut output).await.parse::<u16>().unwrap();
    let fixture = Fixture::start(SocketAddr::from(([127, 0, 0, 1], port)), policy).await;
    (tls, output, fixture)
}

async fn use_gateway(tls: &mut Child, fixture: &Fixture) {
    tls.stdin
        .as_mut()
        .unwrap()
        .write_all(format!("{}\n", fixture.address.port()).as_bytes())
        .await
        .unwrap();
}

async fn finish(mut tls: Child, fixture: Fixture) {
    let result = timeout(WAIT, tls.wait()).await.unwrap().unwrap();
    fixture.finish().await;
    assert!(result.success(), "Python TLS peer failed: {result}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "manual controlled TLS lab requires Python 3 and OpenSSL"]
async fn live_tls_transfer_stops_on_each_authority_change() {
    for (change, policy) in [
        (Change::Lease, Policy::ExpiringLease),
        (Change::Generation, Policy::Direct),
        (Change::Revocation, Policy::Direct),
    ] {
        let (mut tls, mut output, mut fixture) = start("transfer", policy).await;
        let resolver = fixture.start_dns();
        use_gateway(&mut tls, &fixture).await;
        assert_eq!(line(&mut output).await, "verified-both-directions");
        timeout(WAIT, resolver).await.unwrap().unwrap();
        change_authority(&mut fixture, change).await;
        tls.stdin
            .take()
            .unwrap()
            .write_all(b"changed\n")
            .await
            .unwrap();
        assert_eq!(line(&mut output).await, "closed-without-late-data");
        finish(tls, fixture).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "manual controlled TLS lab requires Python 3 and OpenSSL"]
async fn real_tls_refused_for_wrong_sni_unavailable_origin_and_protected_policy() {
    for (mode, policy) in [
        ("wrong-sni", Policy::Direct),
        ("unavailable", Policy::Direct),
        ("protected", Policy::Protected),
    ] {
        let (mut tls, mut output, mut fixture) = start(mode, policy).await;
        let resolver = fixture.start_dns();
        use_gateway(&mut tls, &fixture).await;
        assert_eq!(line(&mut output).await, "handshake-refused");
        if mode == "unavailable" {
            timeout(WAIT, resolver).await.unwrap().unwrap();
        } else {
            resolver.abort();
            if let Err(error) = resolver.await {
                assert!(error.is_cancelled());
            }
        }
        finish(tls, fixture).await;
    }
}
