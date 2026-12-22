//! Opt-in network test: bootstraps against the real Tor network and fetches from a local onion
//! service (C tor in a container) through the loopback SOCKS port.
//!
//! ```text
//! RUN_TOR_NETWORK_TESTS=1 cargo test --offline --locked -- --ignored
//! ```
//!
//! Needs Docker and the image `navia-tor-onion-test:local` (C tor + socat). The container is named
//! `navia-tor-onion` and is removed when the test ends, pass or fail.

use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use navia_tor::{TorConfig, TorManager, TorStatus};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const IMAGE: &str = "navia-tor-onion-test:local";
const CONTAINER: &str = "navia-tor-onion";
const RUN_SH: &str = include_str!("support/onion/run.sh");
const HTTP_SH: &str = include_str!("support/onion/http.sh");

fn docker(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("docker").args(args).output()
}

/// Removes the container on drop.
struct Onion;

impl Drop for Onion {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", CONTAINER]);
    }
}

fn start_onion(scripts: &Path) -> (Onion, String) {
    for (name, body) in [("run.sh", RUN_SH), ("http.sh", HTTP_SH)] {
        let p = scripts.join(name);
        std::fs::File::create(&p)
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    }
    let _ = docker(&["rm", "-f", CONTAINER]);
    let guard = Onion;
    let mount = format!("{}:/onion:ro", scripts.display());
    let out = docker(&[
        "run",
        "-d",
        "--name",
        CONTAINER,
        "-v",
        &mount,
        "--entrypoint",
        "sh",
        IMAGE,
        "/onion/run.sh",
    ])
    .expect("docker is installed");
    assert!(
        out.status.success(),
        "docker run: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let out = docker(&["exec", CONTAINER, "cat", "/var/lib/tor/hs_http/hostname"]).unwrap();
        let host = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && host.ends_with(".onion") {
            return (guard, host);
        }
        assert!(
            Instant::now() < deadline,
            "the onion service has no hostname after 90 s"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// SOCKS5 login with `secret` (RFC 1929; the username is the isolation key) and CONNECT by
/// hostname; returns the reply code.
async fn socks_connect(s: &mut TcpStream, secret: &str, host: &str) -> u8 {
    s.write_all(&[5, 1, 2]).await.unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [5, 2]);
    let mut login = vec![1, 7];
    login.extend_from_slice(b"network");
    login.push(u8::try_from(secret.len()).unwrap());
    login.extend_from_slice(secret.as_bytes());
    s.write_all(&login).await.unwrap();
    let mut status = [0u8; 2];
    s.read_exact(&mut status).await.unwrap();
    assert_eq!(status, [1, 0]);
    let mut req = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut head = [0u8; 10];
    s.read_exact(&mut head).await.unwrap();
    head[1]
}

async fn get(port: u16, secret: &str, host: &str) -> Result<String, String> {
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let rep = socks_connect(&mut s, secret, host).await;
    if rep != 0 {
        return Err(format!("socks reply {rep}"));
    }
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    s.read_to_end(&mut body).await.map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Retry until the onion descriptor is published and reachable (up to about 3 minutes).
async fn get_eventually(port: u16, secret: &str, host: &str) -> String {
    let mut last = String::new();
    for _ in 0..18 {
        match get(port, secret, host).await {
            Ok(body) if body.contains("hello-from-onion") => return body,
            Ok(body) => last = format!("unexpected body {body:?}"),
            Err(e) => last = e,
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    panic!("no answer from the onion service: {last}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "network: set RUN_TOR_NETWORK_TESTS=1 and run with --ignored"]
async fn bootstraps_and_fetches_from_a_local_onion_service() {
    assert_eq!(
        std::env::var("RUN_TOR_NETWORK_TESTS").as_deref(),
        Ok("1"),
        "set RUN_TOR_NETWORK_TESTS=1 to run the Tor network test"
    );
    let scripts = tempfile::tempdir().unwrap();
    let (_onion, host) = start_onion(scripts.path());

    let dirs = tempfile::tempdir().unwrap();
    let (state, cache) = (dirs.path().join("state"), dirs.path().join("cache"));
    let mgr = TorManager::new();
    mgr.start(TorConfig {
        state_dir: state.to_str().unwrap().into(),
        cache_dir: cache.to_str().unwrap().into(),
        onion_hosts: vec![host.clone()],
        bridge_lines: vec![],
        pt_endpoints: vec![],
    })
    .await
    .unwrap();

    let t = Instant::now();
    while mgr.status() != TorStatus::Ready {
        assert!(
            t.elapsed() < Duration::from_secs(300),
            "bootstrap stuck at {:?}",
            mgr.status()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!("bootstrap {:.1}s", t.elapsed().as_secs_f64());

    let secret = mgr.proxy_secret().unwrap();
    let port_a = mgr.open_port("whistle-a".into()).await.unwrap();
    let port_b = mgr.open_port("whistle-b".into()).await.unwrap();
    assert_ne!(port_a, port_b);
    assert!(get_eventually(port_a, &secret, &host)
        .await
        .starts_with("HTTP/1.1 200"));
    assert!(get_eventually(port_b, &secret, &host)
        .await
        .contains("hello-from-onion"));

    // Clearnet stays unreachable through the live port.
    let mut s = TcpStream::connect(("127.0.0.1", port_a)).await.unwrap();
    assert_eq!(socks_connect(&mut s, &secret, "example.com").await, 2);

    mgr.wipe().await.unwrap();
    assert!(!state.exists() && !cache.exists());
    assert_eq!(mgr.status(), TorStatus::Off);
}
