//! Lifecycle: one Arti session, one isolated client and SOCKS listener per isolation key.
//!
//! A session is one tokio runtime (two worker threads) that owns the Arti client, the status task,
//! the bootstrap task, every listener and the proxy secret every listener demands. `stop` aborts the tasks, drops the client and then shuts
//! the runtime down, so nothing of the session runs, or writes to disk, afterwards; `wipe` relies
//! on that before it deletes the state and cache directories.
//!
//! The exported async methods never need a tokio context of their own: they spawn on the
//! session's runtime and await the `JoinHandle`, or run on a plain thread, so a Kotlin or Swift
//! executor can poll them from any thread.
//!
//! Cancellation: a foreign caller may drop an exported future (a cancelled Kotlin coroutine frees
//! it). `stop`, `wipe` and `wipe_paths` therefore run their whole body, teardown, status update and
//! deletion, on one detached thread that holds the lifecycle lock, and the future only awaits its
//! result. Dropping the future after the lock was taken changes nothing; a later `start` waits for
//! the thread.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use arti_client::config::TorClientConfigBuilder;
use arti_client::{BootstrapBehavior, DormantMode, TorClient, TorClientConfig};
use futures_util::StreamExt;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::JoinHandle;
use tor_rtcompat::PreferredRuntime;

use crate::bridges::{BridgePlan, PtEndpoint};
use crate::error::TorError;
use crate::onion;
use crate::panic_hook;
use crate::secret::ProxySecret;
use crate::socks::{self, Observer, SocksListener, TorDialer};
use crate::status::{map_bootstrap, StatusHub, StatusListener, TorStatus};

/// Isolation keys are opaque app strings (the whistle DID, "directory"); this bounds them.
const MAX_KEY_LEN: usize = 256;
/// Listeners per session.
const MAX_PORTS: usize = 64;
/// How long `stop` waits for the session's threads before it lets them go.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// App-supplied configuration. `Debug` prints counts only: the fields name onion hosts and bridges.
#[derive(Clone, uniffi::Record)]
pub struct TorConfig {
    /// Absolute path of Arti's state directory (keys, guards). Dedicated to Tor.
    pub state_dir: String,
    /// Absolute path of Arti's cache directory (consensus, microdescriptors). Dedicated to Tor and
    /// different from `state_dir`.
    pub cache_dir: String,
    /// The v3 `.onion` hosts a SOCKS port may dial (one to eight).
    pub onion_hosts: Vec<String>,
    /// Bridge lines (snowflake or webtunnel). Bridges are enabled exactly when this is non-empty.
    pub bridge_lines: Vec<String>,
    /// Local SOCKS5 listeners of the app's in-process PT host, one per transport used.
    pub pt_endpoints: Vec<PtEndpoint>,
}

impl std::fmt::Debug for TorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TorConfig")
            .field("onion_hosts", &self.onion_hosts.len())
            .field("bridge_lines", &self.bridge_lines.len())
            .field("pt_endpoints", &self.pt_endpoints.len())
            .finish_non_exhaustive()
    }
}

/// A config that passed every check, with nothing yet touched on disk or network.
struct Validated {
    state_dir: PathBuf,
    cache_dir: PathBuf,
    onion_hosts: HashSet<String>,
    bridges: BridgePlan,
}

/// An absolute path that is not the filesystem root.
fn check_dir(s: &str) -> Result<PathBuf, TorError> {
    let p = Path::new(s);
    if s.is_empty() || s.contains('\0') || !p.is_absolute() || p.components().count() < 2 {
        return Err(TorError::InvalidConfig);
    }
    Ok(p.to_path_buf())
}

impl Validated {
    fn new(cfg: &TorConfig) -> Result<Self, TorError> {
        let state_dir = check_dir(&cfg.state_dir)?;
        let cache_dir = check_dir(&cfg.cache_dir)?;
        if state_dir == cache_dir {
            return Err(TorError::InvalidConfig);
        }
        Ok(Self {
            state_dir,
            cache_dir,
            onion_hosts: onion::validate_hosts(&cfg.onion_hosts)?,
            bridges: BridgePlan::new(&cfg.bridge_lines, &cfg.pt_endpoints)?,
        })
    }

    /// The Arti config for a mobile app sandbox.
    fn arti_config(&self) -> Result<TorClientConfig, TorError> {
        let mut b = TorClientConfigBuilder::from_directories(&self.state_dir, &self.cache_dir);
        // The app sandbox (noBackupFilesDir / Application Support) is private to the app;
        // fs-mistrust's owner and mode checks add nothing there and can reject Android dirs.
        b.storage().permissions().dangerously_trust_everyone();
        self.bridges.apply(&mut b)?;
        b.build().map_err(|_| TorError::InvalidConfig)
    }
}

/// Install rustls' ring provider once per process (Arti's rustls runtime requires one).
///
/// Idempotent: a second call, or a provider the host installed first, is left in place. Not
/// exported through UniFFI; `TorManager::start` calls it, and Rust callers that build an Arti
/// client themselves call it before that.
pub fn install_crypto_provider() {
    // Err means a provider is already installed (idempotent for our purposes).
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Run blocking `f` on a plain thread and await its result without needing a runtime.
async fn off_runtime<T, F>(f: F) -> Result<T, TorError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("navia-tor-blocking".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .map_err(|_| TorError::Internal)?;
    rx.await.map_err(|_| TorError::Internal)
}

/// Remove a file, symlink or directory tree; a missing path is success. Three attempts, because a
/// thread that was still closing a file can make the first `remove_dir_all` fail.
fn remove_tree(p: &Path) -> io::Result<()> {
    let mut last = None;
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
        let result = match std::fs::symlink_metadata(p) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => Err(e),
            // A symlink is removed, never followed.
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(p),
            Ok(_) => std::fs::remove_file(p),
        };
        match result {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => last = Some(e),
        }
        if matches!(std::fs::symlink_metadata(p), Err(e) if e.kind() == io::ErrorKind::NotFound) {
            return Ok(());
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("path still exists")))
}

/// Delete both directories (both are attempted even if the first fails). Blocking.
fn delete_dirs((state, cache): &(PathBuf, PathBuf)) -> Result<(), TorError> {
    let a = remove_tree(state);
    let b = remove_tree(cache);
    a.and(b).map_err(|_| TorError::StateIo)
}

/// What a running session shares with its tasks and with `open_port`.
struct Shared {
    handle: Handle,
    client: Arc<TorClient<PreferredRuntime>>,
    onion_hosts: HashSet<String>,
    /// The password of every listener of this session; wiped when the session ends.
    secret: Arc<ProxySecret>,
    ports: Mutex<HashMap<String, SocksListener>>,
    /// Serialises `open_port`, so two calls for one key cannot both bind.
    open_gate: tokio::sync::Mutex<()>,
}

impl Shared {
    fn ports(&self) -> MutexGuard<'_, HashMap<String, SocksListener>> {
        // The map holds plain handles, so a poisoned lock is still usable.
        self.ports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Runs inside the session's runtime.
    async fn open(&self, key: String, observer: Option<Observer>) -> Result<u16, TorError> {
        let _gate = self.open_gate.lock().await;
        {
            let mut ports = self.ports();
            match ports.get(&key) {
                Some(l) if l.is_alive() => return Ok(l.port()),
                // The accept task is gone (its port is closed): bind a fresh listener.
                Some(_) => {
                    ports.remove(&key);
                }
                None => {}
            }
            if ports.len() >= MAX_PORTS {
                return Err(TorError::TooManyPorts);
            }
        }
        // One new isolation group per key: its streams never share a circuit with another key's.
        let dialer = Arc::new(TorDialer::new(self.client.isolated_client()));
        let listener = socks::serve(dialer, &self.onion_hosts, self.secret.clone(), observer)
            .await
            .map_err(|_| TorError::ListenerFailed)?;
        let port = listener.port();
        self.ports().insert(key, listener);
        Ok(port)
    }
}

/// A running session. Owns the runtime, so it is torn down in one place.
struct Active {
    shared: Arc<Shared>,
    runtime: Runtime,
    tasks: Vec<JoinHandle<()>>,
}

impl Active {
    /// Abort every task and listener, drop the client and shut the runtime down. Blocks for up to
    /// [`SHUTDOWN_GRACE`], so it runs on a plain thread, never on a runtime worker.
    fn teardown(self) {
        let Active {
            shared,
            runtime,
            tasks,
        } = self;
        // First: from here on no connection can authenticate, whatever is still running.
        shared.secret.wipe();
        for t in &tasks {
            t.abort();
        }
        let listeners: Vec<SocksListener> = shared.ports().drain().map(|(_, l)| l).collect();
        // The client is dropped inside the runtime's context, then the runtime goes; it drops
        // every task that is still pending, which closes the listening sockets.
        let guard = runtime.enter();
        drop(listeners);
        drop(tasks);
        drop(shared);
        drop(guard);
        runtime.shutdown_timeout(SHUTDOWN_GRACE);
    }
}

/// Follow Arti's bootstrap events and publish them as [`TorStatus`].
async fn drive_status(client: Arc<TorClient<PreferredRuntime>>, hub: Arc<StatusHub>) {
    let publish = |s: &arti_client::status::BootstrapStatus| {
        let blocked = s.blocked();
        hub.update(map_bootstrap(
            s.ready_for_traffic(),
            blocked.as_ref().map(|b| b.kind()).as_ref(),
            s.as_frac(),
        ));
    };
    publish(&client.bootstrap_status());
    let mut events = client.bootstrap_events();
    while let Some(s) = events.next().await {
        publish(&s);
    }
}

/// Owns one Arti session at a time and the status it reports.
///
/// Concurrency: `Send + Sync`. All methods may be called from any thread. `start`, `stop`, `wipe`
/// and `wipe_paths` are serialised against each other; `open_port`, `close_port` and
/// `set_dormant` work on the running session and fail or do nothing once it is gone. The type
/// holds the session's proxy secret in memory and wipes it on stop; Arti's own keys live in
/// `state_dir`.
#[derive(uniffi::Object)]
pub struct TorManager {
    core: Arc<Core>,
    /// Held by `start` and by the detached unit of `stop`/`wipe`/`wipe_paths`.
    lifecycle: Arc<tokio::sync::Mutex<()>>,
}

/// The state of a manager that the detached stop/wipe thread works on.
struct Core {
    hub: Arc<StatusHub>,
    active: Mutex<Option<Active>>,
    /// Directories of the last session (or of the last `wipe_paths`), for `wipe`.
    dirs: Mutex<Option<(PathBuf, PathBuf)>>,
}

impl Core {
    fn active_lock(&self) -> MutexGuard<'_, Option<Active>> {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn dirs_lock(&self) -> MutexGuard<'_, Option<(PathBuf, PathBuf)>> {
        self.dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn shared(&self) -> Option<Arc<Shared>> {
        self.active_lock().as_ref().map(|a| a.shared.clone())
    }

    /// Tear the session down (if any) and publish `Off`. Blocking; call on a plain thread.
    fn stop_blocking(&self) {
        // The guard is released before the teardown: `close_port` and friends must not wait on it.
        let active = self.active_lock().take();
        if let Some(a) = active {
            a.teardown();
        }
        self.hub.update(TorStatus::Off);
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // Dropped without `stop`: the tasks and listeners die with the runtime, without waiting.
        let active = self
            .active
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(a) = active {
            a.shared.secret.wipe();
            for t in &a.tasks {
                t.abort();
            }
            a.runtime.shutdown_background();
        }
    }
}

#[uniffi::export]
impl TorManager {
    /// A manager with no session. Status is `Off`. Nothing is started, no thread is spawned and
    /// no file is touched until `start`. Installs the process-wide panic hook on first use.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        panic_hook::install();
        Arc::new(Self {
            core: Arc::new(Core {
                hub: StatusHub::new(),
                active: Mutex::new(None),
                dirs: Mutex::new(None),
            }),
            lifecycle: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    /// Validate the config, create the Arti client and begin bootstrapping in the background.
    /// Returns once the client exists; follow progress with `status` or a listener.
    ///
    /// # Errors
    /// `TorError::AlreadyStarted`; `TorError::InvalidConfig`, `TorError::InvalidOnionHost`,
    /// `TorError::InvalidBridgeLine`, `TorError::UnsupportedTransport`,
    /// `TorError::InvalidPtEndpoint` or `TorError::MissingPtEndpoint` for a bad config (nothing
    /// is touched then); `TorError::ClientInit` when Arti cannot open its directories.
    pub async fn start(&self, config: TorConfig) -> Result<(), TorError> {
        self.start_session(&config, true).await
    }

    /// The current status, read from memory. Does not block and may be called from any thread,
    /// including the UI thread. For changes as they happen use `set_status_listener`.
    #[must_use]
    pub fn status(&self) -> TorStatus {
        self.core.hub.current()
    }

    /// Set (or clear, with `None`) the status listener. A new listener is called once, at once,
    /// with the current status.
    pub fn set_status_listener(&self, listener: Option<Arc<dyn StatusListener>>) {
        self.core.hub.set_listener(listener);
    }

    /// The loopback port of the SOCKS5 listener for `isolation_key`, opened on first use.
    ///
    /// One key is one isolated Arti client: streams of different keys never share a circuit. The
    /// same key returns the same port until `close_port`, `stop` or `wipe`. The listener accepts
    /// CONNECT to the configured onion hosts on port 80 and nothing else, from a SOCKS5 client that
    /// authenticates with `proxy_secret` (see there). Streams of connections with different SOCKS
    /// usernames never share a circuit either; use the isolation key as the username. The port
    /// works as soon as the session exists, but dials only succeed once the status is `Ready`.
    ///
    /// # Errors
    /// `TorError::NotStarted`, `TorError::InvalidIsolationKey` (empty or over 256 bytes),
    /// `TorError::TooManyPorts` (64 listeners), `TorError::ListenerFailed`.
    ///
    /// A key whose listener died (its accept task ended) is bound again on a new port.
    pub async fn open_port(&self, isolation_key: String) -> Result<u16, TorError> {
        self.open_port_observed(isolation_key, None).await
    }

    /// The password of this session's SOCKS ports: 64 lowercase hex characters (256 random bits),
    /// new on every `start`, in memory only. Every port refuses a connection that is not SOCKS5
    /// with the username/password method (RFC 1929) and this value as the password; the username
    /// is the isolation key of the connection (1 to 255 bytes). `stop` and `wipe` wipe the secret.
    ///
    /// The returned copy is the caller's to guard: keep it in memory, never log or persist it, and
    /// drop it with the session.
    ///
    /// # Errors
    /// `TorError::NotStarted` without a running session.
    pub fn proxy_secret(&self) -> Result<String, TorError> {
        self.core
            .shared()
            .and_then(|s| s.secret.reveal())
            .ok_or(TorError::NotStarted)
    }

    /// Close the listener of `isolation_key` and cut its open connections. No-op for an unknown
    /// key, an empty key or a manager without a session. Does not block: the connections are
    /// aborted, not drained.
    pub fn close_port(&self, isolation_key: String) {
        // Dropping the listener aborts its accept task and with it every connection.
        let listener = self
            .core
            .shared()
            .and_then(|s| s.ports().remove(&isolation_key));
        drop(listener);
    }

    /// Put Arti's background work to sleep (`true`, on app background) or wake it (`false`, on
    /// resume). No-op without a session.
    pub fn set_dormant(&self, dormant: bool) {
        if let Some(shared) = self.core.shared() {
            shared.client.set_dormant(if dormant {
                DormantMode::Soft
            } else {
                DormantMode::Normal
            });
        }
    }

    /// Stop the session: close every port, end every task and thread. State on disk is kept.
    /// No-op without a session. The manager can be started again afterwards.
    ///
    /// Dropping the returned future does not cancel the stop once it has begun.
    ///
    /// # Errors
    /// `TorError::Internal` if the shutdown thread could not run.
    pub async fn stop(&self) -> Result<(), TorError> {
        self.exclusive(|core| {
            core.stop_blocking();
            Ok(())
        })
        .await
    }

    /// Stop the session, then delete the state and cache directories of the last `start`
    /// (or `wipe_paths`). Afterwards no file or directory of either is left. Idempotent.
    ///
    /// Dropping the returned future does not cancel the wipe once it has begun: the deletion still
    /// completes.
    ///
    /// # Errors
    /// `TorError::NotConfigured` if the manager has not seen the directories yet (use
    /// `wipe_paths`); `TorError::StateIo` if a deletion failed.
    pub async fn wipe(&self) -> Result<(), TorError> {
        self.exclusive(|core| {
            let dirs = core.dirs_lock().clone().ok_or(TorError::NotConfigured)?;
            core.stop_blocking();
            delete_dirs(&dirs)
        })
        .await
    }

    /// Like `wipe`, for a fresh process that has not started Tor yet (panic wipe, "reset Tor").
    /// Deletes exactly these two directories, plus those of an earlier `start` if they differ.
    /// Like `wipe`, it runs to completion when its future is dropped.
    ///
    /// # Arguments
    /// * `state_dir`, `cache_dir` - Absolute paths of the two directories `TorConfig` would name.
    ///   Different, not the filesystem root.
    ///
    /// # Errors
    /// `TorError::InvalidConfig` for a path that is not absolute or is the root, equal
    /// directories; otherwise as `wipe`.
    pub async fn wipe_paths(&self, state_dir: String, cache_dir: String) -> Result<(), TorError> {
        let state = check_dir(&state_dir)?;
        let cache = check_dir(&cache_dir)?;
        if state == cache {
            return Err(TorError::InvalidConfig);
        }
        self.exclusive(move |core| {
            let earlier = core.dirs_lock().replace((state.clone(), cache.clone()));
            core.stop_blocking();
            delete_dirs(&(state, cache))?;
            match earlier {
                Some(old) => delete_dirs(&old),
                None => Ok(()),
            }
        })
        .await
    }
}

impl TorManager {
    /// Run `f` on a plain thread while holding the lifecycle lock. The thread owns the lock and
    /// finishes `f` even if the caller drops this future after the lock was taken; dropping it
    /// while it still waits for the lock does nothing at all.
    async fn exclusive<T, F>(&self, f: F) -> Result<T, TorError>
    where
        T: Send + 'static,
        F: FnOnce(&Core) -> Result<T, TorError> + Send + 'static,
    {
        let life = self.lifecycle.clone().lock_owned().await;
        let core = self.core.clone();
        off_runtime(move || {
            let _life = life;
            f(&core)
        })
        .await?
    }

    /// `start`, with a switch that keeps unit tests off the network.
    async fn start_session(&self, config: &TorConfig, bootstrap: bool) -> Result<(), TorError> {
        let _life = self.lifecycle.lock().await;
        if self.core.active_lock().is_some() {
            return Err(TorError::AlreadyStarted);
        }
        let valid = Validated::new(config)?;
        let secret = Arc::new(ProxySecret::generate()?);
        install_crypto_provider();
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("navia-tor")
            .enable_all()
            .build()
            .map_err(|_| TorError::Internal)?;
        let handle = runtime.handle().clone();

        // Remembered before Arti touches the disk, so `wipe` can clean up after a failed start.
        *self.core.dirs_lock() = Some((valid.state_dir.clone(), valid.cache_dir.clone()));
        let created = handle
            .spawn(async move {
                let config = valid.arti_config()?;
                // Manual: nothing touches the network until `bootstrap` below.
                let client = TorClient::builder()
                    .config(config)
                    .bootstrap_behavior(BootstrapBehavior::Manual)
                    .create_unbootstrapped()
                    .map_err(|_| TorError::ClientInit)?;
                Ok::<_, TorError>((client, valid.onion_hosts))
            })
            .await;
        let (client, onion_hosts) = match created {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                let _ = off_runtime(move || runtime.shutdown_timeout(SHUTDOWN_GRACE)).await;
                return Err(e);
            }
            Err(_) => {
                let _ = off_runtime(move || runtime.shutdown_timeout(SHUTDOWN_GRACE)).await;
                return Err(TorError::Internal);
            }
        };
        let mut tasks = vec![handle.spawn(drive_status(client.clone(), self.core.hub.clone()))];
        if bootstrap {
            let (client, hub) = (client.clone(), self.core.hub.clone());
            tasks.push(handle.spawn(async move {
                if client.bootstrap().await.is_err() {
                    hub.update(TorStatus::Stalled {
                        reason: "bootstrap_failed".to_string(),
                    });
                }
            }));
        }
        let shared = Arc::new(Shared {
            handle,
            client: client.clone(),
            onion_hosts,
            secret,
            ports: Mutex::new(HashMap::new()),
            open_gate: tokio::sync::Mutex::new(()),
        });
        *self.core.active_lock() = Some(Active {
            shared,
            runtime,
            tasks,
        });
        // Arti's own first event may not have arrived yet; make "started" visible at once.
        self.core.hub.update(map_bootstrap(false, None, 0.0));
        Ok(())
    }

    /// `open_port` with an observer of the requests (examples and diagnostics; not exported).
    #[doc(hidden)]
    pub async fn open_port_observed(
        &self,
        isolation_key: String,
        observer: Option<Observer>,
    ) -> Result<u16, TorError> {
        if isolation_key.is_empty() || isolation_key.len() > MAX_KEY_LEN {
            return Err(TorError::InvalidIsolationKey);
        }
        let shared = self.core.shared().ok_or(TorError::NotStarted)?;
        let handle = shared.handle.clone();
        // The task owns the only clone of `shared`; if the session stops, the task is dropped
        // with the runtime and this call sees a cancelled join.
        match handle
            .spawn(async move { shared.open(isolation_key, observer).await })
            .await
        {
            Ok(r) => r,
            Err(e) if e.is_cancelled() => Err(TorError::NotStarted),
            Err(_) => Err(TorError::Internal),
        }
    }

    /// Address of the Arti client behind a key's listener, for connections with the SOCKS username
    /// `user` (isolation tests).
    #[cfg(test)]
    fn client_id_of(&self, key: &str, user: &[u8]) -> Option<usize> {
        self.core
            .shared()?
            .ports()
            .get(key)
            .and_then(|l| l.client_id(user))
    }

    /// Address of the session's base client (isolation tests).
    #[cfg(test)]
    fn base_client_id(&self) -> Option<usize> {
        self.core.shared().map(|s| Arc::as_ptr(&s.client) as usize)
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::task::{Context, Waker};

    use super::*;
    use crate::onion::tests::{HOST_A, HOST_B};
    use crate::socks::MAX_ISOLATION_KEYS;
    use crate::testutil::block_on;

    fn config(dir: &Path) -> TorConfig {
        TorConfig {
            state_dir: dir.join("state").to_str().unwrap().to_string(),
            cache_dir: dir.join("cache").to_str().unwrap().to_string(),
            onion_hosts: vec![HOST_A.to_string(), HOST_B.to_string()],
            bridge_lines: vec![],
            pt_endpoints: vec![],
        }
    }

    fn start(m: &TorManager, c: &TorConfig) -> Result<(), TorError> {
        block_on(m.start_session(c, false))
    }

    /// Plain-thread SOCKS5 CONNECT with the credentials `user` and `password`. `Err` holds the
    /// status of a refused sub-negotiation (RFC 1929); `Ok` holds the CONNECT reply code. A reply
    /// that takes over 15 s panics.
    fn socks_connect_as(
        port: u16,
        user: &[u8],
        password: &[u8],
        host: &str,
        target_port: u16,
    ) -> Result<u8, u8> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        s.write_all(&[5, 1, 2]).unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).unwrap();
        assert_eq!(m, [5, 2]);
        let mut auth = vec![1, u8::try_from(user.len()).unwrap()];
        auth.extend_from_slice(user);
        auth.push(u8::try_from(password.len()).unwrap());
        auth.extend_from_slice(password);
        s.write_all(&auth).unwrap();
        let mut status = [0u8; 2];
        s.read_exact(&mut status).unwrap();
        if status != [1, 0] {
            return Err(status[1]);
        }
        let mut r = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
        r.extend_from_slice(host.as_bytes());
        r.extend_from_slice(&target_port.to_be_bytes());
        s.write_all(&r).unwrap();
        let mut head = [0u8; 4];
        s.read_exact(&mut head).unwrap();
        Ok(head[1])
    }

    /// [`socks_connect_as`] with the session's secret; returns the CONNECT reply code.
    fn socks_connect(m: &TorManager, port: u16, host: &str, target_port: u16) -> u8 {
        let secret = m.proxy_secret().unwrap();
        socks_connect_as(port, b"test", secret.as_bytes(), host, target_port).unwrap()
    }

    #[test]
    fn a_bad_config_starts_nothing_and_touches_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let ok = config(dir.path());
        let m = TorManager::new();

        let mut cases: Vec<(TorConfig, TorError)> = Vec::new();
        let mut c = ok.clone();
        c.state_dir = "relative/state".into();
        cases.push((c, TorError::InvalidConfig));
        let mut c = ok.clone();
        c.cache_dir = "/".into();
        cases.push((c, TorError::InvalidConfig));
        let mut c = ok.clone();
        c.cache_dir = c.state_dir.clone();
        cases.push((c, TorError::InvalidConfig));
        let mut c = ok.clone();
        c.onion_hosts = vec!["example.com".into()];
        cases.push((c, TorError::InvalidOnionHost));
        let mut c = ok.clone();
        c.onion_hosts = vec![];
        cases.push((c, TorError::InvalidOnionHost));
        let mut c = ok.clone();
        c.bridge_lines = vec![
            "obfs4 192.0.2.5:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=AAAA iat-mode=0"
                .into(),
        ];
        c.pt_endpoints = vec![PtEndpoint {
            transport: "obfs4".into(),
            port: 47000,
        }];
        cases.push((c, TorError::UnsupportedTransport));
        let mut c = ok;
        c.bridge_lines = crate::bridges::builtin_snowflake_bridge_lines();
        cases.push((c, TorError::MissingPtEndpoint));

        for (cfg, want) in cases {
            assert_eq!(start(&m, &cfg), Err(want));
            assert_eq!(m.status(), TorStatus::Off);
        }
        assert!(!dir.path().join("state").exists() && !dir.path().join("cache").exists());
        assert_eq!(block_on(m.open_port("k".into())), Err(TorError::NotStarted));
        assert_eq!(m.proxy_secret(), Err(TorError::NotStarted));
    }

    #[test]
    fn start_reports_status_and_stop_returns_to_off() {
        struct Rec(Mutex<Vec<TorStatus>>);
        impl StatusListener for Rec {
            fn on_status(&self, s: TorStatus) {
                self.0.lock().unwrap().push(s);
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        let m = TorManager::new();
        let rec = Arc::new(Rec(Mutex::new(Vec::new())));
        m.set_status_listener(Some(rec.clone()));

        start(&m, &cfg).unwrap();
        // Unbootstrapped: not ready, no progress.
        assert_eq!(m.status(), TorStatus::Bootstrapping { pct: 0 });
        assert_eq!(start(&m, &cfg), Err(TorError::AlreadyStarted));
        block_on(m.stop()).unwrap();
        assert_eq!(m.status(), TorStatus::Off);
        block_on(m.stop()).unwrap(); // idempotent

        let seen = rec.0.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                TorStatus::Off,
                TorStatus::Bootstrapping { pct: 0 },
                TorStatus::Off
            ]
        );
        // State stays on disk after stop.
        assert!(dir.path().join("state").exists());
        // And the manager starts again.
        start(&m, &cfg).unwrap();
        assert_eq!(m.status(), TorStatus::Bootstrapping { pct: 0 });
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn isolation_keys_get_their_own_client_and_port() {
        let dir = tempfile::tempdir().unwrap();
        let m = TorManager::new();
        start(&m, &config(dir.path())).unwrap();

        let a = block_on(m.open_port("whistle-a".into())).unwrap();
        let b = block_on(m.open_port("whistle-b".into())).unwrap();
        let dir_port = block_on(m.open_port("directory".into())).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, dir_port);
        assert_ne!(b, dir_port);

        // The same key reuses the port and the client.
        let id_a = m.client_id_of("whistle-a", b"u").unwrap();
        assert_eq!(block_on(m.open_port("whistle-a".into())), Ok(a));
        assert_eq!(m.client_id_of("whistle-a", b"u"), Some(id_a));

        // Distinct keys are distinct clients, and none is the session's base client.
        let ids = [
            id_a,
            m.client_id_of("whistle-b", b"u").unwrap(),
            m.client_id_of("directory", b"u").unwrap(),
        ];
        let base = m.base_client_id().unwrap();
        assert!(ids.iter().all(|i| *i != base));
        assert!(ids[0] != ids[1] && ids[0] != ids[2] && ids[1] != ids[2]);

        // Closing a key frees its port; the key can be opened again.
        m.close_port("whistle-a".into());
        m.close_port("no-such-key".into());
        assert!(m.client_id_of("whistle-a", b"u").is_none());
        block_on(m.open_port("whistle-a".into())).unwrap();
        assert!(m.client_id_of("whistle-a", b"u").is_some());
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn usernames_are_isolation_keys_of_their_own() {
        let dir = tempfile::tempdir().unwrap();
        let m = TorManager::new();
        start(&m, &config(dir.path())).unwrap();
        block_on(m.open_port("p".into())).unwrap();
        block_on(m.open_port("q".into())).unwrap();

        // Two usernames on one port are two clients; one username is one client, every time.
        let key_a = m.client_id_of("p", b"key-a").unwrap();
        let key_b = m.client_id_of("p", b"key-b").unwrap();
        assert_ne!(key_a, key_b);
        assert_eq!(m.client_id_of("p", b"key-a"), Some(key_a));
        assert_eq!(m.client_id_of("p", b"key-b"), Some(key_b));
        // The same username on another port is not shared with this one.
        assert_ne!(m.client_id_of("q", b"key-a"), Some(key_a));
        // The session's base client serves none of them.
        let base = m.base_client_id().unwrap();
        assert!(key_a != base && key_b != base);
        // The username is compared as bytes: case, and a trailing byte, make another key.
        let ids = [
            m.client_id_of("p", b"KEY-A").unwrap(),
            m.client_id_of("p", b"key-a\0").unwrap(),
        ];
        assert!(ids.iter().all(|i| *i != key_a) && ids[0] != ids[1]);

        // 64 keys per port in all (two are in use already); a known one still resolves at the cap.
        for i in 4..MAX_ISOLATION_KEYS {
            assert!(m
                .client_id_of("p", format!("fill-{i}").as_bytes())
                .is_some());
        }
        assert!(m.client_id_of("p", b"one-too-many").is_none());
        assert_eq!(m.client_id_of("p", b"key-a"), Some(key_a));
        // Another port has its own budget.
        assert!(m.client_id_of("q", b"one-too-many").is_some());
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn the_proxy_secret_is_per_session_and_wiped_on_stop() {
        const AUTH_FAILED: u8 = 1;
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        let m = TorManager::new();
        assert_eq!(m.proxy_secret(), Err(TorError::NotStarted));

        start(&m, &cfg).unwrap();
        let first = m.proxy_secret().unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(m.proxy_secret().as_deref(), Ok(first.as_str()));
        let port = block_on(m.open_port("k".into())).unwrap();
        assert_eq!(socks_connect(&m, port, "example.com", 80), 2);
        let secret = m.core.shared().unwrap().secret.clone();
        assert!(secret.verify(first.as_bytes()));
        block_on(m.stop()).unwrap();
        assert_eq!(m.proxy_secret(), Err(TorError::NotStarted));
        assert!(!secret.verify(first.as_bytes()));

        // A new session has a new secret, and the old one opens nothing in it.
        start(&m, &cfg).unwrap();
        let second = m.proxy_secret().unwrap();
        assert_ne!(first, second);
        let port = block_on(m.open_port("k".into())).unwrap();
        assert_eq!(
            socks_connect_as(port, b"k", first.as_bytes(), "example.com", 80),
            Err(AUTH_FAILED)
        );
        assert_eq!(
            socks_connect_as(port, b"k", second.as_bytes(), "example.com", 80),
            Ok(2)
        );
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn key_and_port_limits() {
        let dir = tempfile::tempdir().unwrap();
        let m = TorManager::new();
        start(&m, &config(dir.path())).unwrap();
        assert_eq!(
            block_on(m.open_port(String::new())),
            Err(TorError::InvalidIsolationKey)
        );
        assert_eq!(
            block_on(m.open_port("k".repeat(MAX_KEY_LEN + 1))),
            Err(TorError::InvalidIsolationKey)
        );
        assert!(block_on(m.open_port("k".repeat(MAX_KEY_LEN))).is_ok());
        for i in 1..MAX_PORTS {
            block_on(m.open_port(format!("key-{i}"))).unwrap();
        }
        assert_eq!(
            block_on(m.open_port("one-too-many".into())),
            Err(TorError::TooManyPorts)
        );
        // An existing key still resolves at the cap.
        assert!(block_on(m.open_port("key-1".into())).is_ok());
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn the_port_enforces_the_allow_list_through_a_real_manager() {
        let dir = tempfile::tempdir().unwrap();
        let m = TorManager::new();
        start(&m, &config(dir.path())).unwrap();
        let port = block_on(m.open_port("k".into())).unwrap();
        const NOT_ALLOWED: u8 = 2;
        assert_eq!(socks_connect(&m, port, "example.com", 80), NOT_ALLOWED);
        assert_eq!(
            socks_connect(&m, port, &HOST_A.replace("bgnz", "bgny"), 80),
            NOT_ALLOWED
        );
        assert_eq!(socks_connect(&m, port, HOST_A, 443), NOT_ALLOWED);
        // A listed host on port 80 is allowed by policy; the client is not bootstrapped, so the
        // dial fails and the app sees "host unreachable" (the WAITING_FOR_TOR case), not a refusal.
        const HOST_UNREACHABLE: u8 = 4;
        assert_eq!(
            socks_connect(&m, port, &HOST_A.to_ascii_uppercase(), 80),
            HOST_UNREACHABLE
        );
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn stop_closes_every_port() {
        let dir = tempfile::tempdir().unwrap();
        let m = TorManager::new();
        start(&m, &config(dir.path())).unwrap();
        let port = block_on(m.open_port("k".into())).unwrap();
        assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
        block_on(m.stop()).unwrap();
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
        assert_eq!(block_on(m.open_port("k".into())), Err(TorError::NotStarted));
        m.set_dormant(true); // no-op without a session
        m.close_port("k".into());
    }

    #[test]
    fn dormant_toggles_on_a_running_session() {
        let dir = tempfile::tempdir().unwrap();
        let m = TorManager::new();
        start(&m, &config(dir.path())).unwrap();
        m.set_dormant(true);
        m.set_dormant(false);
        block_on(m.stop()).unwrap();
    }

    fn files_under(p: &Path) -> usize {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.is_dir() => {
                1 + std::fs::read_dir(p)
                    .unwrap()
                    .map(|e| files_under(&e.unwrap().path()))
                    .sum::<usize>()
            }
            Ok(_) => 1,
            Err(_) => 0,
        }
    }

    #[test]
    fn wipe_stops_then_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        let (state, cache) = (PathBuf::from(&cfg.state_dir), PathBuf::from(&cfg.cache_dir));
        let m = TorManager::new();
        start(&m, &cfg).unwrap();
        let port = block_on(m.open_port("k".into())).unwrap();
        // Arti created something, and the app (or Arti later) has nested files too.
        assert!(files_under(&state) > 0, "the session created no state");
        std::fs::create_dir_all(cache.join("a/b/c")).unwrap();
        std::fs::write(cache.join("a/b/c/consensus"), b"x").unwrap();
        std::fs::write(state.join("keystore-extra"), b"y").unwrap();
        // A symlink inside is removed, its target is not followed.
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"z").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), state.join("link")).unwrap();

        block_on(m.wipe()).unwrap();
        assert_eq!(files_under(&state), 0);
        assert_eq!(files_under(&cache), 0);
        assert!(!state.exists() && !cache.exists());
        assert!(outside.path().join("keep").exists());
        assert_eq!(m.status(), TorStatus::Off);
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
        // Idempotent, and the session can be rebuilt from nothing.
        block_on(m.wipe()).unwrap();
        start(&m, &cfg).unwrap();
        assert!(state.exists());
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn wipe_paths_works_in_a_fresh_process() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        let (state, cache) = (PathBuf::from(&cfg.state_dir), PathBuf::from(&cfg.cache_dir));
        std::fs::create_dir_all(state.join("deep")).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(state.join("deep/key"), b"k").unwrap();
        std::fs::write(cache.join("c"), b"c").unwrap();

        let m = TorManager::new();
        assert_eq!(block_on(m.wipe()), Err(TorError::NotConfigured));
        assert!(state.exists());
        assert_eq!(
            block_on(m.wipe_paths("relative".into(), cfg.cache_dir.clone())),
            Err(TorError::InvalidConfig)
        );
        assert_eq!(
            block_on(m.wipe_paths("/".into(), cfg.cache_dir.clone())),
            Err(TorError::InvalidConfig)
        );
        assert_eq!(
            block_on(m.wipe_paths(cfg.state_dir.clone(), cfg.state_dir.clone())),
            Err(TorError::InvalidConfig)
        );
        assert!(state.exists() && cache.exists());

        block_on(m.wipe_paths(cfg.state_dir.clone(), cfg.cache_dir.clone())).unwrap();
        assert!(!state.exists() && !cache.exists());
        // Missing directories are fine.
        block_on(m.wipe_paths(cfg.state_dir, cfg.cache_dir)).unwrap();
    }

    #[test]
    fn wipe_paths_also_stops_a_running_session() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        let m = TorManager::new();
        start(&m, &cfg).unwrap();
        let port = block_on(m.open_port("k".into())).unwrap();
        block_on(m.wipe_paths(cfg.state_dir.clone(), cfg.cache_dir.clone())).unwrap();
        assert_eq!(m.status(), TorStatus::Off);
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
        assert!(!Path::new(&cfg.state_dir).exists());
    }

    #[test]
    fn a_state_directory_that_cannot_be_created_is_client_init() {
        let dir = tempfile::tempdir().unwrap();
        // A file where the state directory should be.
        let blocker = dir.path().join("state");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let m = TorManager::new();
        assert_eq!(start(&m, &config(dir.path())), Err(TorError::ClientInit));
        assert_eq!(m.status(), TorStatus::Off);
        assert_eq!(block_on(m.open_port("k".into())), Err(TorError::NotStarted));
        // The failed start recorded the directories, so wipe cleans up after it.
        block_on(m.wipe()).unwrap();
        assert!(!blocker.exists());
        // And the manager is usable afterwards.
        start(&m, &config(dir.path())).unwrap();
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn debug_prints_counts_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = config(dir.path());
        c.bridge_lines = crate::bridges::builtin_snowflake_bridge_lines();
        let shown = format!("{c:?}");
        assert!(shown.contains("onion_hosts: 2"), "{shown}");
        for secret in [HOST_A, HOST_B, "2B280B23", "snowflake-broker", "state"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }

    /// Poll `fut` once without a waker, then drop it: a caller that cancelled right after the call
    /// began. Returns whether the first poll was still pending.
    fn poll_once_and_drop<F: Future>(fut: F) -> bool {
        let mut fut = Box::pin(fut);
        let pending = fut
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending();
        drop(fut);
        pending
    }

    fn wait_until(what: &str, f: impl Fn() -> bool) {
        for _ in 0..1000 {
            if f() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for: {what}");
    }

    #[test]
    fn a_dial_during_bootstrap_answers_host_unreachable() {
        // A real bootstrap, kept offline: the only bridge is a PT endpoint nobody listens on, so
        // Arti holds its bootstrap lock and retries without leaving the machine.
        let closed_port = {
            let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config(dir.path());
        cfg.bridge_lines = crate::bridges::builtin_snowflake_bridge_lines();
        cfg.pt_endpoints = vec![PtEndpoint {
            transport: "snowflake".into(),
            port: closed_port,
        }];
        let m = TorManager::new();
        block_on(m.start_session(&cfg, true)).unwrap();
        let port = block_on(m.open_port("k".into())).unwrap();
        // Give the bootstrap task time to take Arti's lock.
        std::thread::sleep(Duration::from_millis(500));
        assert_ne!(m.status(), TorStatus::Ready);
        const HOST_UNREACHABLE: u8 = 4;
        assert_eq!(socks_connect(&m, port, HOST_A, 80), HOST_UNREACHABLE);
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn a_listener_that_died_is_bound_again() {
        let dir = tempfile::tempdir().unwrap();
        let m = TorManager::new();
        start(&m, &config(dir.path())).unwrap();
        let old_port = block_on(m.open_port("k".into())).unwrap();
        let old_client = m.client_id_of("k", b"u").unwrap();
        let alive = || {
            m.core
                .shared()
                .and_then(|s| s.ports().get("k").map(SocksListener::is_alive))
        };
        assert_eq!(alive(), Some(true));

        m.core.shared().unwrap().ports().get("k").unwrap().kill();
        wait_until("accept task ended", || alive() == Some(false));
        assert!(TcpStream::connect(("127.0.0.1", old_port)).is_err());

        // The same key answers with a live port again, on a new isolated client.
        let port = block_on(m.open_port("k".into())).unwrap();
        assert_eq!(alive(), Some(true));
        assert_ne!(m.client_id_of("k", b"u"), Some(old_client));
        assert_eq!(socks_connect(&m, port, "example.com", 80), 2);
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn a_dead_listener_does_not_count_against_the_port_limit() {
        let dir = tempfile::tempdir().unwrap();
        let m = TorManager::new();
        start(&m, &config(dir.path())).unwrap();
        for i in 0..MAX_PORTS {
            block_on(m.open_port(format!("key-{i}"))).unwrap();
        }
        m.core
            .shared()
            .unwrap()
            .ports()
            .get("key-0")
            .unwrap()
            .kill();
        wait_until("accept task ended", || {
            !m.core.shared().unwrap().ports()["key-0"].is_alive()
        });
        assert!(block_on(m.open_port("key-0".into())).is_ok());
        assert_eq!(
            block_on(m.open_port("one-too-many".into())),
            Err(TorError::TooManyPorts)
        );
        block_on(m.stop()).unwrap();
    }

    #[test]
    fn a_dropped_wipe_still_deletes_the_state_and_reports_off() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        let (state, cache) = (PathBuf::from(&cfg.state_dir), PathBuf::from(&cfg.cache_dir));
        let m = TorManager::new();
        start(&m, &cfg).unwrap();
        let port = block_on(m.open_port("k".into())).unwrap();
        assert!(files_under(&state) > 0);

        assert!(
            poll_once_and_drop(m.wipe()),
            "wipe finished on its first poll"
        );
        wait_until("state and cache deleted", || {
            !state.exists() && !cache.exists() && m.status() == TorStatus::Off
        });
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());

        // The same for a fresh-process wipe of a running session.
        start(&m, &cfg).unwrap();
        assert!(state.exists());
        assert!(poll_once_and_drop(
            m.wipe_paths(cfg.state_dir.clone(), cfg.cache_dir.clone())
        ));
        wait_until("state and cache deleted", || {
            !state.exists() && !cache.exists() && m.status() == TorStatus::Off
        });
        assert_eq!(block_on(m.open_port("k".into())), Err(TorError::NotStarted));
    }

    #[test]
    fn a_dropped_stop_still_stops_and_a_later_start_waits_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        let m = TorManager::new();
        start(&m, &cfg).unwrap();
        let port = block_on(m.open_port("k".into())).unwrap();
        assert!(poll_once_and_drop(m.stop()));
        // `start` takes the lifecycle lock the detached stop holds, so it cannot see the old session.
        start(&m, &cfg).unwrap();
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
        assert_eq!(m.status(), TorStatus::Bootstrapping { pct: 0 });
        assert!(Path::new(&cfg.state_dir).exists());
        block_on(m.stop()).unwrap();
        assert_eq!(m.status(), TorStatus::Off);
    }
}
