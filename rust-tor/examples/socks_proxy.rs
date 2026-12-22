//! Helper: `socks_proxy <state> <cache> <onion-host[,host...]>`
//! Bootstraps, opens one listener, prints `PORT=<n>` and `SECRET_FILE=<path>`: an owner-only
//! file under `<state>` holding the SOCKS5 password (with any non-empty username), so the
//! secret never reaches a terminal or log. Logs every request as
//! `REQ host=<as received> port=<p> outcome=<...>` and runs until killed.

use std::sync::Arc;
use std::time::Duration;

use navia_tor::manager::{TorConfig, TorManager};
use navia_tor::status::TorStatus;

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let cfg = TorConfig {
        state_dir: a[1].clone(),
        cache_dir: a[2].clone(),
        onion_hosts: a[3].split(',').map(str::to_owned).collect(),
        bridge_lines: vec![],
        pt_endpoints: vec![],
    };
    let mgr = TorManager::new();
    mgr.start(cfg).await.expect("start");
    while mgr.status() != TorStatus::Ready {
        if let TorStatus::Stalled { reason } = mgr.status() {
            eprintln!("STALLED={reason}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("BOOTSTRAPPED");
    let obs: navia_tor::socks::Observer =
        Arc::new(|h, p, o| println!("REQ host={h} port={p} outcome={o:?}"));
    let port = mgr
        .open_port_observed("example".to_string(), Some(obs))
        .await
        .expect("listener");
    println!("PORT={port}");
    let secret_file = std::path::Path::new(&a[1]).join("socks_proxy.secret");
    write_owner_only(&secret_file, mgr.proxy_secret().expect("secret").as_bytes());
    println!("SECRET_FILE={}", secret_file.display());
    std::future::pending::<()>().await;
}

/// Writes `bytes` to a file only its owner can read.
fn write_owner_only(path: &std::path::Path, bytes: &[u8]) {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path).expect("secret file");
    file.write_all(bytes).expect("secret written");
}
