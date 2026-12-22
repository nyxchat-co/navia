//! Timing harness: `bench <state> <cache> [onion-host] [extra-isolation-keys]`
//! Prints one `KEY=value` per line so a shell loop can collect medians. The onion fetch goes
//! through the loopback SOCKS port, like the apps do.

use std::time::{Duration, Instant};

use navia_tor::manager::{TorConfig, TorManager};
use navia_tor::status::TorStatus;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn rss_kb() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

/// SOCKS5 login with `secret` (RFC 1929, username `bench`) and CONNECT by hostname through `port`,
/// then an HTTP GET; returns (connect s, total s).
async fn http_get(port: u16, secret: &str, host: &str) -> Result<(f64, f64), String> {
    let t = Instant::now();
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(&[5, 1, 2]).await.map_err(|e| e.to_string())?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.map_err(|e| e.to_string())?;
    let mut login = vec![1, 5];
    login.extend_from_slice(b"bench");
    login.push(u8::try_from(secret.len()).map_err(|e| e.to_string())?);
    login.extend_from_slice(secret.as_bytes());
    s.write_all(&login).await.map_err(|e| e.to_string())?;
    let mut status = [0u8; 2];
    s.read_exact(&mut status).await.map_err(|e| e.to_string())?;
    if status != [1, 0] {
        return Err(format!("socks login {}", status[1]));
    }
    let mut req = vec![
        5,
        1,
        0,
        3,
        u8::try_from(host.len()).map_err(|e| e.to_string())?,
    ];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut head = [0u8; 10];
    s.read_exact(&mut head).await.map_err(|e| e.to_string())?;
    if head[1] != 0 {
        return Err(format!("socks reply {}", head[1]));
    }
    let connect = t.elapsed().as_secs_f64();
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    s.read_to_end(&mut body).await.map_err(|e| e.to_string())?;
    if !String::from_utf8_lossy(&body).contains("hello-from-onion") {
        return Err(format!(
            "unexpected body: {:?}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok((connect, t.elapsed().as_secs_f64()))
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (state, cache) = (a[1].clone(), a[2].clone());
    let onion = a.get(3).cloned();
    let extra: usize = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(0);

    println!("RSS_START_KB={}", rss_kb());
    let cfg = TorConfig {
        state_dir: state,
        cache_dir: cache,
        onion_hosts: onion.iter().cloned().collect(),
        bridge_lines: vec![],
        pt_endpoints: vec![],
    };
    let mgr = TorManager::new();
    let t = Instant::now();
    mgr.start(cfg).await.expect("start");
    println!("CREATE_S={:.3}", t.elapsed().as_secs_f64());
    println!("RSS_CREATED_KB={}", rss_kb());

    let t = Instant::now();
    loop {
        match mgr.status() {
            TorStatus::Ready => break,
            TorStatus::Stalled { reason } if t.elapsed() > Duration::from_secs(300) => {
                println!("BOOTSTRAP_ERROR={reason}");
                std::process::exit(2);
            }
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    println!("BOOTSTRAP_S={:.3}", t.elapsed().as_secs_f64());
    println!("RSS_BOOTSTRAPPED_KB={}", rss_kb());

    if let Some(host) = onion {
        let secret = mgr.proxy_secret().expect("secret");
        let port = mgr.open_port("bench-0".into()).await.expect("port");
        match http_get(port, &secret, &host).await {
            Ok((conn, total)) => {
                println!("ONION_FIRST_CONNECT_S={conn:.3}\nONION_FIRST_GET_S={total:.3}")
            }
            Err(e) => println!("ONION_ERROR={e}"),
        }
        for i in 0..extra {
            // New isolation key => new circuits, descriptor already cached.
            let port = mgr.open_port(format!("bench-iso-{i}")).await.expect("port");
            match http_get(port, &secret, &host).await {
                Ok((conn, _)) => println!("ONION_ISOLATED_{i}_CONNECT_S={conn:.3}"),
                Err(e) => println!("ONION_ISOLATED_{i}_ERROR={e}"),
            }
        }
        println!("RSS_AFTER_ONION_KB={}", rss_kb());
    }
    mgr.stop().await.expect("stop");
}
