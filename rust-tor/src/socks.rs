//! Loopback SOCKS5 listener in front of one isolated Arti client.
//!
//! Rules: bind 127.0.0.1 on an ephemeral port, CONNECT only, the target
//! must be a hostname (never an IP) that is on the onion allow-list (exact, case-insensitive), on
//! port 80 only. Anything else is refused with a SOCKS "not allowed" or "command not supported"
//! reply and is never dialled, so the port cannot reach clearnet.
//!
//! Who may use the port: only a client that knows the session's proxy secret (`ProxySecret`).
//! The connection must speak SOCKS5 and offer the username/password method (RFC 1929); the password
//! must equal the secret. SOCKS4, a greeting without that method (no-auth included), garbage and a
//! wrong password are refused before anything reaches Arti. The username is the isolation key:
//! connections with different usernames never share a circuit (`TorDialer`).
//!
//! Concurrency: a listener is one accept task that owns a `JoinSet` of connection tasks. Aborting
//! the accept task (`close`, drop, or runtime shutdown) drops the set, which aborts every open
//! connection. A connection holds one of [`MAX_PREAUTH`] pre-auth places until it has
//! authenticated (and for at most [`AUTH_TIMEOUT`]), then one of [`MAX_CONNECTIONS`] permits for the
//! rest of its life; a connection that fails to authenticate never takes the second kind, so a
//! flood of strangers cannot use up the room of the app. When every pre-auth place is taken, the
//! new connection takes the place of the oldest one, which is cut: a loopback client sends its
//! greeting and credentials within a moment, so it is almost never the oldest, while a stranger
//! that holds a place idle always is. Silent strangers therefore cannot keep the app out; what
//! remains is a local app that connects faster than a login takes, which can cut logins in flight
//! (the client retries) and costs the listener some CPU. A failed `accept` is retried after a short
//! pause, so the task ends only when it is aborted.
//!
//! A dial is bounded: it fails at once while the Tor client is not ready for traffic, gives up after
//! [`DIAL_TIMEOUT`], and is dropped when the client hangs up first, so an abandoned connection never
//! holds its permit.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arti_client::TorClient;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tor_rtcompat::PreferredRuntime;
use tor_socksproto::{
    Buffer, Handshake, NextStep, SocksAddr, SocksCmd, SocksProxyHandshake, SocksRequest,
    SocksStatus,
};
use zeroize::Zeroizing;

use crate::secret::ProxySecret;

/// The only port the listener will dial.
pub const ALLOWED_PORT: u16 = 80;
/// Authenticated connections served at once per listener; further ones are closed once they have
/// authenticated.
pub const MAX_CONNECTIONS: usize = 64;
/// Connections per listener that may be in the greeting and credentials exchange at once; a further
/// one takes the place of the oldest, which is closed. Separate from [`MAX_CONNECTIONS`], so
/// connections that never authenticate cannot take the place of those that do. The more places,
/// the more connections a stranger must open within one login to cut it.
pub const MAX_PREAUTH: usize = 64;
/// Isolation keys (SOCKS usernames) one listener keeps a client for; a connection with a new one
/// past this is answered "host unreachable".
pub const MAX_ISOLATION_KEYS: usize = 64;
/// How long the greeting and the credentials may take. A loopback client sends them at once.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(3);
/// How long one dial may take (descriptor fetch and rendezvous included) before the client is told
/// "host unreachable".
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(120);
/// How long an authenticated client may take to send its request.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Pause after a failed `accept` (fd exhaustion, an aborted queued connection).
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
/// Bytes a client may send while its dial is pending; they are replayed to the upstream. Past this
/// the socket is no longer watched for a hang-up and only [`DIAL_TIMEOUT`] bounds the dial.
const MAX_READAHEAD: usize = 16 * 1024;

/// What happened to one SOCKS request; reported to the optional observer (examples, tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Dialled through Tor.
    Accepted,
    /// Refused by policy (reason is a static tag).
    Refused(&'static str),
    /// Allowed by policy but the Tor connection failed or timed out.
    DialFailed,
    /// Allowed by policy; the client hung up before the dial finished.
    Abandoned,
}

/// Observer callback: `(requested host as received, port, outcome)`. It sees the target name, so
/// it is for in-process diagnostics only and is never wired to the FFI or to a log.
pub type Observer = Arc<dyn Fn(&str, u16, &Outcome) + Send + Sync>;

/// A byte stream the listener can pump.
pub(crate) trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// What `accept` yields: the stream of one new connection.
pub(crate) trait Accept: Send + 'static {
    fn accept(&self) -> impl Future<Output = io::Result<TcpStream>> + Send;
}

impl Accept for TcpListener {
    // Not `async fn`: the returned future must be named `Send` for `tokio::spawn`.
    #[allow(clippy::manual_async_fn)]
    fn accept(&self) -> impl Future<Output = io::Result<TcpStream>> + Send {
        async move { TcpListener::accept(self).await.map(|(sock, _peer)| sock) }
    }
}

pub(crate) type DialFuture = Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncStream>>> + Send>>;

/// Where allowed connections go. Production dials through Tor; tests count and fake the dial.
pub(crate) trait Dialer: Send + Sync + 'static {
    /// Connect to `host` (already allow-listed, lowercase) on port 80. `isolation` is the SOCKS
    /// username of the connection: dials with different `isolation` never share a circuit.
    fn dial(&self, host: &str, isolation: &[u8]) -> DialFuture;
    /// Identity of the Tor client that dials for `isolation` (its address), for the isolation
    /// tests; `None` when the dialer would refuse that key.
    #[cfg(test)]
    fn client_id(&self, isolation: &[u8]) -> Option<usize>;
}

/// Dials through one isolated Arti client (the port's), and through one more isolated client per
/// SOCKS username: two usernames, like two ports, never share a circuit.
pub(crate) struct TorDialer {
    port_client: Arc<TorClient<PreferredRuntime>>,
    by_isolation: Mutex<HashMap<Vec<u8>, Arc<TorClient<PreferredRuntime>>>>,
}

impl TorDialer {
    /// `port_client` is the isolated client of the port; its own streams are never used.
    pub(crate) fn new(port_client: Arc<TorClient<PreferredRuntime>>) -> Self {
        Self {
            port_client,
            by_isolation: Mutex::new(HashMap::new()),
        }
    }

    /// The client of `isolation`, made on first use. At most [`MAX_ISOLATION_KEYS`] of them.
    fn client_for(&self, isolation: &[u8]) -> io::Result<Arc<TorClient<PreferredRuntime>>> {
        // The map only grows by whole entries, so a poisoned lock is still usable.
        let mut clients = self
            .by_isolation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(client) = clients.get(isolation) {
            return Ok(client.clone());
        }
        if clients.len() >= MAX_ISOLATION_KEYS {
            return Err(io::Error::other("too many isolation keys on this port"));
        }
        let client = self.port_client.isolated_client();
        clients.insert(isolation.to_vec(), client.clone());
        Ok(client)
    }
}

impl Dialer for TorDialer {
    fn dial(&self, host: &str, isolation: &[u8]) -> DialFuture {
        let client = self.client_for(isolation);
        let host = host.to_string();
        Box::pin(async move {
            let client = client?;
            // `connect` on a client that is bootstrapping waits for the bootstrap to end (Arti
            // holds one lock across it), which can take minutes or never. Answer at once instead:
            // the app retries when the status is `Ready`.
            if !client.bootstrap_status().ready_for_traffic() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "tor is not ready for traffic",
                ));
            }
            // DataStream implements tokio's AsyncRead/AsyncWrite with arti's `tokio` feature.
            let stream = client
                .connect((host.as_str(), ALLOWED_PORT))
                .await
                .map_err(io::Error::other)?;
            Ok(Box::new(stream) as Box<dyn AsyncStream>)
        })
    }

    #[cfg(test)]
    fn client_id(&self, isolation: &[u8]) -> Option<usize> {
        self.client_for(isolation)
            .ok()
            .map(|c| Arc::as_ptr(&c) as usize)
    }
}

/// A running listener. Dropping it (or `close`) stops accepting and aborts open connections.
pub struct SocksListener {
    addr: SocketAddr,
    task: Option<JoinHandle<()>>,
    #[cfg(test)]
    dialer: Arc<dyn Dialer>,
}

impl std::fmt::Debug for SocksListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocksListener")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl SocksListener {
    /// Local port the listener is bound to, on the loopback interface. The port is chosen by the
    /// operating system when the listener opens.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Address of the Arti client this listener dials through for connections with the SOCKS
    /// username `isolation` (identity only); `None` when it would refuse that username.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn client_id(&self, isolation: &[u8]) -> Option<usize> {
        self.dialer.client_id(isolation)
    }

    /// Whether the accept task is still running. It ends only when aborted, so `false` means the
    /// listener is dead and its port closed.
    #[must_use]
    pub(crate) fn is_alive(&self) -> bool {
        self.task.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// End the accept task as an unexpected failure would (tests).
    #[cfg(test)]
    pub(crate) fn kill(&self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }

    /// Stop accepting, abort open connections and wait until the accept task is gone (tests; the
    /// manager drops listeners and lets the runtime shutdown reap them).
    #[cfg(test)]
    pub(crate) async fn shutdown(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            // A cancelled task resolves to an error; that is the expected result here.
            let _ = task.await;
        }
    }
}

impl Drop for SocksListener {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// Bind 127.0.0.1:0 and serve SOCKS5 through `dialer` to clients that know `secret`. Must run
/// inside the session's runtime.
///
/// `onion_hosts` are matched case-insensitively and exactly (no suffix match).
pub(crate) async fn serve(
    dialer: Arc<dyn Dialer>,
    onion_hosts: &HashSet<String>,
    secret: Arc<ProxySecret>,
    observer: Option<Observer>,
) -> io::Result<SocksListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    Ok(spawn_listener(
        listener,
        addr,
        dialer,
        onion_hosts,
        secret,
        observer,
        DIAL_TIMEOUT,
    ))
}

/// The pre-auth places of one listener, oldest first. A connection holds a [`PreAuthPlace`] from
/// accept until it has authenticated or ended; taking a place when all are held evicts the oldest.
struct PreAuthPlaces {
    capacity: usize,
    held: Mutex<PreAuthHeld>,
}

#[derive(Default)]
struct PreAuthHeld {
    next_id: u64,
    /// `(id, evict)`: the sender wakes the connection that holds the place.
    queue: VecDeque<(u64, oneshot::Sender<()>)>,
}

impl PreAuthPlaces {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            held: Mutex::new(PreAuthHeld::default()),
        })
    }

    /// Take a place for a new connection; with none free, the oldest holder is told to go.
    fn take(self: &Arc<Self>) -> PreAuthPlace {
        let (evict, evicted) = oneshot::channel();
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let id = held.next_id;
        held.next_id += 1;
        let oldest = if held.queue.len() >= self.capacity {
            held.queue.pop_front()
        } else {
            None
        };
        held.queue.push_back((id, evict));
        drop(held);
        if let Some((_, oldest)) = oldest {
            // The holder may be gone already; then there is nobody to tell.
            let _ = oldest.send(());
        }
        PreAuthPlace {
            places: self.clone(),
            id,
            evicted,
        }
    }

    #[cfg(test)]
    fn held(&self) -> usize {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .queue
            .len()
    }
}

/// One held pre-auth place; dropping it gives the place back.
struct PreAuthPlace {
    places: Arc<PreAuthPlaces>,
    id: u64,
    evicted: oneshot::Receiver<()>,
}

impl PreAuthPlace {
    /// Resolves when a newer connection has taken this place; never otherwise.
    async fn evicted(&mut self) {
        if (&mut self.evicted).await.is_err() {
            // The sender is dropped only with the place itself, which is not the case here.
            std::future::pending::<()>().await;
        }
    }
}

impl Drop for PreAuthPlace {
    fn drop(&mut self) {
        let mut held = self
            .places
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        held.queue.retain(|(id, _)| *id != self.id);
    }
}

/// What every connection task of one listener shares.
struct Ctx {
    dialer: Arc<dyn Dialer>,
    allow: HashSet<String>,
    secret: Arc<ProxySecret>,
    observer: Option<Observer>,
    dial_timeout: Duration,
    /// Authenticated connections ([`MAX_CONNECTIONS`]).
    served: Arc<Semaphore>,
}

/// Run the accept loop on `acceptor` as a task of the current runtime.
pub(crate) fn spawn_listener<A: Accept>(
    acceptor: A,
    addr: SocketAddr,
    dialer: Arc<dyn Dialer>,
    onion_hosts: &HashSet<String>,
    secret: Arc<ProxySecret>,
    observer: Option<Observer>,
    dial_timeout: Duration,
) -> SocksListener {
    #[cfg(test)]
    let listener_dialer = dialer.clone();
    let ctx = Arc::new(Ctx {
        dialer,
        allow: onion_hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
        secret,
        observer,
        dial_timeout,
        served: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
    });
    let preauth = PreAuthPlaces::new(MAX_PREAUTH);
    let task = tokio::spawn(async move {
        let mut conns: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                accepted = acceptor.accept() => {
                    let Ok(sock) = accepted else {
                        // Transient (EMFILE, ECONNABORTED, ...): keep the port and its open
                        // connections, and do not spin while the cause lasts.
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    };
                    // With every place held, the oldest connection that has not authenticated
                    // yet is cut and this one takes its place.
                    let pre = preauth.take();
                    let ctx = ctx.clone();
                    conns.spawn(async move {
                        // Errors on one connection never affect the listener.
                        let _ = handle(sock, &ctx, pre).await;
                    });
                }
                // Reap finished connections; with none running this arm is disabled.
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
            }
        }
    });
    SocksListener {
        addr,
        task: Some(task),
        #[cfg(test)]
        dialer: listener_dialer,
    }
}

/// Policy check, separated so it can be unit-tested without a network.
fn decide(
    req: &SocksRequest,
    allow: &HashSet<String>,
) -> Result<String, (SocksStatus, &'static str)> {
    if req.command() != SocksCmd::CONNECT {
        return Err((SocksStatus::COMMAND_NOT_SUPPORTED, "not-connect"));
    }
    let SocksAddr::Hostname(h) = req.addr() else {
        // A raw IP means the client resolved a name itself (DNS leak) or targets clearnet.
        return Err((SocksStatus::NOT_ALLOWED, "ip-literal"));
    };
    if req.port() != ALLOWED_PORT {
        return Err((SocksStatus::NOT_ALLOWED, "port"));
    }
    let host = h.as_ref().to_ascii_lowercase();
    if !allow.contains(&host) {
        return Err((SocksStatus::NOT_ALLOWED, "host-not-listed"));
    }
    Ok(host)
}

async fn handle(mut sock: TcpStream, ctx: &Ctx, mut pre: PreAuthPlace) -> io::Result<()> {
    let (isolation, _served) = tokio::time::timeout(AUTH_TIMEOUT, async {
        tokio::select! {
            authenticated = authenticate(&mut sock, &ctx.secret, &ctx.served) => authenticated,
            () = pre.evicted() => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "socks pre-auth place taken by a newer connection",
            )),
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks auth timeout"))??;
    // Authenticated: the pre-auth place is free for the next stranger, `_served` is kept to the end.
    drop(pre);

    let (req, mut readahead) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&mut sock))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks handshake timeout"))??;
    let note = |o: &Outcome| {
        if let Some(obs) = &ctx.observer {
            obs(&req.addr().to_string(), req.port(), o);
        }
    };

    let host = match decide(&req, &ctx.allow) {
        Ok(h) => h,
        Err((status, why)) => {
            note(&Outcome::Refused(why));
            let reply = req.reply(status, None).map_err(io::Error::other)?;
            sock.write_all(&reply).await?;
            return Ok(());
        }
    };

    let dialled = dial_unless_hung_up(
        &mut sock,
        &*ctx.dialer,
        &host,
        &isolation,
        &mut readahead,
        ctx.dial_timeout,
    )
    .await;
    match dialled {
        Dial::Connected(mut upstream) => {
            note(&Outcome::Accepted);
            let reply = req
                .reply(SocksStatus::SUCCEEDED, None)
                .map_err(io::Error::other)?;
            sock.write_all(&reply).await?;
            if !readahead.is_empty() {
                upstream.write_all(&readahead).await?;
            }
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
            Ok(())
        }
        Dial::Failed => {
            note(&Outcome::DialFailed);
            let reply = req
                .reply(SocksStatus::HOST_UNREACHABLE, None)
                .map_err(io::Error::other)?;
            sock.write_all(&reply).await?;
            Ok(())
        }
        Dial::HungUp => {
            note(&Outcome::Abandoned);
            Ok(())
        }
    }
}

enum Dial {
    Connected(Box<dyn AsyncStream>),
    Failed,
    HungUp,
}

/// Dial `host` for the isolation key `isolation`, for at most `timeout`, and stop at once if the
/// client closes its side first (the pending dial is dropped, which cancels it). Bytes the client
/// sends meanwhile are appended to `readahead`.
async fn dial_unless_hung_up(
    sock: &mut TcpStream,
    dialer: &dyn Dialer,
    host: &str,
    isolation: &[u8],
    readahead: &mut Vec<u8>,
    timeout: Duration,
) -> Dial {
    let dial = tokio::time::timeout(timeout, dialer.dial(host, isolation));
    tokio::pin!(dial);
    let mut chunk = [0u8; 1024];
    loop {
        tokio::select! {
            dialled = &mut dial => {
                return match dialled {
                    Ok(Ok(upstream)) => Dial::Connected(upstream),
                    // Dial error or timeout.
                    Ok(Err(_)) | Err(_) => Dial::Failed,
                };
            }
            // Cancel-safe: a dropped read loses no bytes.
            n = sock.read(&mut chunk), if readahead.len() < MAX_READAHEAD => match n {
                Ok(0) | Err(_) => return Dial::HungUp,
                Ok(n) => readahead.extend_from_slice(&chunk[..n]),
            },
        }
    }
}

const SOCKS_VERSION: u8 = 5;
const METHOD_USERNAME_PASSWORD: u8 = 0x02;
const METHOD_NONE_ACCEPTABLE: u8 = 0xff;
/// Version of the username/password sub-negotiation (RFC 1929).
const AUTH_VERSION: u8 = 1;
const AUTH_SUCCESS: u8 = 0;
const AUTH_FAILURE: u8 = 1;

/// The SOCKS5 greeting and the RFC 1929 credentials. Only SOCKS5 with the username/password method
/// gets through: SOCKS4, garbage, a greeting that does not offer the method (no-auth included) and
/// a password that is not `secret` end the connection, the last two with the reply the RFC gives.
/// Nothing here touches Arti, and nothing is counted against `served` before the password is right.
///
/// Returns the username (the isolation key, 1 to 255 bytes) and a `served` permit, taken before the
/// success reply so that a connection over the cap is closed unanswered.
async fn authenticate(
    sock: &mut TcpStream,
    secret: &ProxySecret,
    served: &Arc<Semaphore>,
) -> io::Result<(Vec<u8>, OwnedSemaphorePermit)> {
    let refused = || io::Error::new(io::ErrorKind::PermissionDenied, "socks auth refused");

    let mut greeting = [0u8; 2];
    sock.read_exact(&mut greeting).await?;
    if greeting[0] != SOCKS_VERSION {
        // SOCKS4 or not SOCKS at all: no reply, the connection is just closed.
        return Err(refused());
    }
    let mut methods = vec![0u8; usize::from(greeting[1])];
    sock.read_exact(&mut methods).await?;
    if !methods.contains(&METHOD_USERNAME_PASSWORD) {
        sock.write_all(&[SOCKS_VERSION, METHOD_NONE_ACCEPTABLE])
            .await?;
        let _ = sock.shutdown().await;
        return Err(refused());
    }
    sock.write_all(&[SOCKS_VERSION, METHOD_USERNAME_PASSWORD])
        .await?;

    let mut head = [0u8; 2];
    sock.read_exact(&mut head).await?;
    if head[0] != AUTH_VERSION {
        return Err(refused());
    }
    let mut username = vec![0u8; usize::from(head[1])];
    sock.read_exact(&mut username).await?;
    let mut plen = [0u8; 1];
    sock.read_exact(&mut plen).await?;
    let mut password = Zeroizing::new(vec![0u8; usize::from(plen[0])]);
    sock.read_exact(&mut password).await?;

    // Both checks always run: the answer does not depend on which of them failed.
    let secret_ok = secret.verify(&password);
    let username_ok = !username.is_empty();
    if !(secret_ok & username_ok) {
        sock.write_all(&[AUTH_VERSION, AUTH_FAILURE]).await?;
        let _ = sock.shutdown().await;
        return Err(refused());
    }
    let Ok(permit) = served.clone().try_acquire_owned() else {
        // Over the cap: closed without a reply, as at accept before.
        return Err(refused());
    };
    sock.write_all(&[AUTH_VERSION, AUTH_SUCCESS]).await?;
    Ok((username, permit))
}

/// Run the SOCKS5 proxy-side handshake for the request that follows the credentials. Returns the
/// request and any bytes the client sent after it (normally none; a client may pipeline).
///
/// `authenticate` has answered the greeting already, so the library's state machine is started
/// with a no-auth greeting of its own, and the method reply it produces is not sent.
async fn handshake(sock: &mut TcpStream) -> io::Result<(SocksRequest, Vec<u8>)> {
    const GREETING: [u8; 3] = [SOCKS_VERSION, 1, 0];
    let mut hs = SocksProxyHandshake::new();
    let mut buf = Buffer::new();
    buf.unfilled_slice()[..GREETING.len()].copy_from_slice(&GREETING);
    buf.note_received(
        NonZeroUsize::new(GREETING.len()).ok_or_else(|| io::Error::other("empty greeting"))?,
    );
    let mut method_reply_pending = true;
    loop {
        match hs.step(&mut buf).map_err(io::Error::other)? {
            NextStep::Send(data) => {
                // The first send is the reply to the greeting that `authenticate` already answered.
                if !std::mem::take(&mut method_reply_pending) {
                    sock.write_all(&data).await?;
                }
            }
            NextStep::Recv(mut recv) => {
                let n = sock.read(recv.buf()).await?;
                recv.note_received(n).map_err(io::Error::other)?;
            }
            NextStep::Finished(done) => return Ok(done.into_output_and_vec()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{LazyLock, Mutex};

    use tor_socksproto::{SocksAuth, SocksVersion};

    use super::*;

    const ALLOWED: &str = "allowed.onion";
    /// The secret of the listeners under test: drawn once per test run, like a real start.
    static SECRET: LazyLock<String> = LazyLock::new(|| {
        ProxySecret::generate()
            .and_then(|s| s.reveal().ok_or(crate::error::TorError::Internal))
            .expect("a test secret")
    });
    /// A username that stands for no particular isolation key.
    const USER: &[u8] = b"user";

    /// The test secret with its last character changed: a near miss. The new character comes from
    /// another drawn secret, so no password value is written in the source.
    fn wrong_secret() -> String {
        let keep = &SECRET[..SECRET.len() - 1];
        loop {
            let other = ProxySecret::generate()
                .ok()
                .and_then(|s| s.reveal())
                .expect("another secret");
            let candidate = format!("{keep}{}", &other[other.len() - 1..]);
            if candidate != *SECRET {
                return candidate;
            }
        }
    }

    fn secret() -> Arc<ProxySecret> {
        Arc::new(ProxySecret::fixed(&SECRET))
    }

    fn req(addr: SocksAddr, port: u16, cmd: SocksCmd) -> SocksRequest {
        SocksRequest::new(SocksVersion::V5, cmd, addr.clone(), port, SocksAuth::NoAuth)
            .unwrap_or_else(|e| panic!("{e:?}: {addr:?} {port} {cmd:?}"))
    }
    fn host(h: &str) -> SocksAddr {
        SocksAddr::Hostname(h.to_string().try_into().unwrap())
    }
    fn allow() -> HashSet<String> {
        [ALLOWED.to_string()].into()
    }

    #[test]
    fn policy() {
        let allow = allow();
        assert!(decide(&req(host("ALLOWED.onion"), 80, SocksCmd::CONNECT), &allow).is_ok());
        assert_eq!(
            decide(&req(host("ALLOWED.onion"), 80, SocksCmd::CONNECT), &allow).unwrap(),
            ALLOWED
        );
        let refused = |r: SocksRequest| decide(&r, &allow).unwrap_err().1;
        assert_eq!(
            refused(req(host("b.onion"), 80, SocksCmd::CONNECT)),
            "host-not-listed"
        );
        // Exact match only: no subdomain, no suffix, no trailing dot.
        assert_eq!(
            refused(req(host("x.allowed.onion"), 80, SocksCmd::CONNECT)),
            "host-not-listed"
        );
        assert_eq!(
            refused(req(host("allowed.onion."), 80, SocksCmd::CONNECT)),
            "host-not-listed"
        );
        assert_eq!(
            refused(req(host("allowed.onion"), 443, SocksCmd::CONNECT)),
            "port"
        );
        assert_eq!(
            refused(req(host("example.com"), 80, SocksCmd::CONNECT)),
            "host-not-listed"
        );
        assert_eq!(
            refused(req(host("allowed.onion"), 0, SocksCmd::RESOLVE)),
            "not-connect"
        );
        let ip = SocksAddr::Ip("93.184.216.34".parse().unwrap());
        assert_eq!(refused(req(ip, 80, SocksCmd::CONNECT)), "ip-literal");
        let ip6 = SocksAddr::Ip("2001:db8::1".parse().unwrap());
        assert_eq!(refused(req(ip6, 80, SocksCmd::CONNECT)), "ip-literal");
    }

    /// Counts dials and answers each with an in-memory echo of "echo:<host>\n" + what is sent.
    pub(crate) struct FakeDialer {
        pub(crate) dialed: Mutex<Vec<String>>,
        /// The isolation key of each dial, in the order of `dialed`.
        isolations: Mutex<Vec<Vec<u8>>>,
        id: usize,
        delay: Duration,
    }
    impl FakeDialer {
        pub(crate) fn new(id: usize) -> Arc<Self> {
            Self::with_delay(id, Duration::ZERO)
        }
        /// A dialer that takes `delay` to connect.
        fn with_delay(id: usize, delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                dialed: Mutex::new(Vec::new()),
                isolations: Mutex::new(Vec::new()),
                id,
                delay,
            })
        }
        fn dialed(&self) -> Vec<String> {
            self.dialed.lock().unwrap().clone()
        }
        fn isolations(&self) -> Vec<Vec<u8>> {
            self.isolations.lock().unwrap().clone()
        }
    }
    impl Dialer for FakeDialer {
        fn dial(&self, host: &str, isolation: &[u8]) -> DialFuture {
            self.dialed.lock().unwrap().push(host.to_string());
            self.isolations.lock().unwrap().push(isolation.to_vec());
            let host = host.to_string();
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                let (client, mut server) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let _ = server.write_all(format!("echo:{host}\n").as_bytes()).await;
                    let mut buf = [0u8; 256];
                    while let Ok(n) = server.read(&mut buf).await {
                        if n == 0 || server.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                Ok(Box::new(client) as Box<dyn AsyncStream>)
            })
        }
        fn client_id(&self, _isolation: &[u8]) -> Option<usize> {
            Some(self.id)
        }
    }

    async fn listener(d: &Arc<FakeDialer>) -> SocksListener {
        serve(d.clone(), &allow(), secret(), None).await.unwrap()
    }

    async fn connect(l: &SocksListener) -> TcpStream {
        TcpStream::connect((Ipv4Addr::LOCALHOST, l.port()))
            .await
            .unwrap()
    }

    /// SOCKS5 greeting offering username/password, the credentials `user` and `password`, and the
    /// answers to both: the 2-byte method reply and the 2-byte reply to the credentials.
    async fn login_as(s: &mut TcpStream, user: &[u8], password: &[u8]) -> ([u8; 2], [u8; 2]) {
        s.write_all(&[5, 1, 2]).await.unwrap();
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.unwrap();
        let mut auth = vec![1, u8::try_from(user.len()).unwrap()];
        auth.extend_from_slice(user);
        auth.push(u8::try_from(password.len()).unwrap());
        auth.extend_from_slice(password);
        s.write_all(&auth).await.unwrap();
        let mut status = [0u8; 2];
        s.read_exact(&mut status).await.unwrap();
        (method, status)
    }

    /// [`login_as`] with the right password; the reply to the credentials must be a success.
    async fn login(s: &mut TcpStream, user: &[u8]) {
        let (method, status) = login_as(s, user, SECRET.as_bytes()).await;
        assert_eq!((method, status), ([5, 2], [1, 0]));
    }

    /// Whether the peer closes the connection without sending another byte.
    async fn ends_silently(s: &mut TcpStream) -> bool {
        let mut rest = Vec::new();
        // A reset counts as a close.
        let _ = s.read_to_end(&mut rest).await;
        rest.is_empty()
    }

    /// SOCKS5 login as [`USER`] + CONNECT request; returns the 2-byte method reply and the first
    /// 4 bytes of the CONNECT reply (VER REP RSV ATYP).
    async fn socks5(
        s: &mut TcpStream,
        atyp_and_addr: &[u8],
        port: u16,
        cmd: u8,
    ) -> ([u8; 2], [u8; 4]) {
        socks5_as(s, USER, atyp_and_addr, port, cmd).await
    }

    /// [`socks5`] as the user `user`.
    async fn socks5_as(
        s: &mut TcpStream,
        user: &[u8],
        atyp_and_addr: &[u8],
        port: u16,
        cmd: u8,
    ) -> ([u8; 2], [u8; 4]) {
        let (m, status) = login_as(s, user, SECRET.as_bytes()).await;
        assert_eq!(status, [1, 0]);
        let mut r = vec![5, cmd, 0];
        r.extend_from_slice(atyp_and_addr);
        r.extend_from_slice(&port.to_be_bytes());
        s.write_all(&r).await.unwrap();
        let mut head = [0u8; 4];
        // A request the SOCKS parser itself rejects is answered by closing: head stays zero.
        let _ = s.read_exact(&mut head).await;
        (m, head)
    }

    fn domain(h: &str) -> Vec<u8> {
        let mut v = vec![3, u8::try_from(h.len()).unwrap()];
        v.extend_from_slice(h.as_bytes());
        v
    }

    async fn drain_reply_tail(s: &mut TcpStream, atyp: u8) {
        // BND.ADDR + BND.PORT after the 4-byte head.
        let n = match atyp {
            1 => 4 + 2,
            4 => 16 + 2,
            _ => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).await.unwrap();
                usize::from(l[0]) + 2
            }
        };
        let mut skip = vec![0u8; n];
        s.read_exact(&mut skip).await.unwrap();
    }

    const REP_SUCCEEDED: u8 = 0;
    const REP_NOT_ALLOWED: u8 = 2;
    const REP_CMD_UNSUPPORTED: u8 = 7;

    #[tokio::test]
    async fn listed_host_is_dialled_and_pumped() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        let mut s = connect(&l).await;
        let (m, head) = socks5(&mut s, &domain("ALLOWED.onion"), 80, 1).await;
        // The method the listener picks is username/password, nothing else.
        assert_eq!(m, [5, 2]);
        assert_eq!(head[1], REP_SUCCEEDED);
        drain_reply_tail(&mut s, head[3]).await;
        s.write_all(b"ping").await.unwrap();
        let mut got = vec![0u8; "echo:allowed.onion\nping".len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"echo:allowed.onion\nping");
        // The dialer saw the lowercase allow-listed name, once, under the username as its key.
        assert_eq!(d.dialed(), vec![ALLOWED.to_string()]);
        assert_eq!(d.isolations(), vec![USER.to_vec()]);
    }

    #[tokio::test]
    async fn refused_targets_are_never_dialled() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;

        let cases: Vec<(&str, Vec<u8>, u16, u8, u8)> = vec![
            (
                "unlisted onion",
                domain("other.onion"),
                80,
                1,
                REP_NOT_ALLOWED,
            ),
            (
                "clearnet name",
                domain("example.com"),
                80,
                1,
                REP_NOT_ALLOWED,
            ),
            (
                "subdomain",
                domain("x.allowed.onion"),
                80,
                1,
                REP_NOT_ALLOWED,
            ),
            ("wrong port 443", domain(ALLOWED), 443, 1, REP_NOT_ALLOWED),
            ("wrong port 8080", domain(ALLOWED), 8080, 1, REP_NOT_ALLOWED),
            (
                "ipv4 literal",
                vec![1, 93, 184, 216, 34],
                80,
                1,
                REP_NOT_ALLOWED,
            ),
            (
                "ipv4 loopback",
                vec![1, 127, 0, 0, 1],
                80,
                1,
                REP_NOT_ALLOWED,
            ),
            (
                "ipv6 literal",
                [
                    &[4u8][..],
                    &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                ]
                .concat(),
                80,
                1,
                REP_NOT_ALLOWED,
            ),
            ("BIND", domain(ALLOWED), 80, 2, REP_CMD_UNSUPPORTED),
            ("UDP ASSOCIATE", domain(ALLOWED), 80, 3, REP_CMD_UNSUPPORTED),
        ];
        for (name, addr, port, cmd, rep) in cases {
            let mut s = connect(&l).await;
            let (_, head) = socks5(&mut s, &addr, port, cmd).await;
            if head == [0; 4] {
                // The SOCKS parser drops commands it does not implement (BIND, UDP ASSOCIATE)
                // by closing the connection; every other case must get a reply.
                assert!(cmd != 1, "{name}: closed without a reply");
                continue;
            }
            assert_eq!(head[0], 5, "{name}");
            assert_eq!(head[1], rep, "{name}");
        }
        assert!(
            d.dialed().is_empty(),
            "a refused target reached the dialer: {:?}",
            d.dialed()
        );
    }

    /// Greeting bytes, then the answer to them: what the listener sends back.
    async fn greet(l: &SocksListener, greeting: &[u8]) -> Vec<u8> {
        let mut s = connect(l).await;
        s.write_all(greeting).await.unwrap();
        let mut reply = Vec::new();
        // A reset counts as a close.
        let _ = s.read_to_end(&mut reply).await;
        reply
    }

    #[tokio::test]
    async fn a_greeting_without_username_password_is_refused() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        // "No acceptable methods", then the close.
        for (name, greeting) in [
            ("no authentication", &[5u8, 1, 0][..]),
            ("no authentication and GSSAPI", &[5, 2, 0, 1][..]),
            ("no methods at all", &[5, 0][..]),
        ] {
            assert_eq!(greet(&l, greeting).await, vec![5, 0xff], "{name}");
        }
        // Even a request pipelined behind a no-auth greeting is never read, let alone dialled.
        let mut request = vec![5, 1, 0, 5, 1, 0, 3, u8::try_from(ALLOWED.len()).unwrap()];
        request.extend_from_slice(ALLOWED.as_bytes());
        request.extend_from_slice(&80u16.to_be_bytes());
        let reply = greet(&l, &request).await;
        assert!(reply.is_empty() || reply == [5, 0xff], "{reply:?}");
        assert!(d.dialed().is_empty(), "{:?}", d.dialed());
    }

    #[tokio::test]
    async fn socks4_is_refused_without_a_reply() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        // SOCKS4 CONNECT to an IP, with and without a user id, and SOCKS4a to the listed name.
        let mut v4a = vec![4, 1, 0, 80, 0, 0, 0, 1, 0];
        v4a.extend_from_slice(b"allowed.onion\0");
        for (name, request) in [
            ("v4 ip", vec![4, 1, 0, 80, 93, 184, 216, 34, 0]),
            ("v4 user id", vec![4, 1, 0, 80, 93, 184, 216, 34, b'u', 0]),
            ("v4a listed name", v4a),
        ] {
            let mut s = connect(&l).await;
            s.write_all(&request).await.unwrap();
            assert!(ends_silently(&mut s).await, "{name}");
        }
        assert!(d.dialed().is_empty(), "{:?}", d.dialed());
    }

    #[tokio::test]
    async fn a_wrong_password_is_refused_before_anything_is_dialled() {
        const FAILURE: [u8; 2] = [1, 1];
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        let flipped = wrong_secret();
        assert_ne!(flipped, *SECRET);
        let cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
            ("wrong", USER.to_vec(), b"hunter2".to_vec()),
            ("empty password", USER.to_vec(), Vec::new()),
            (
                "prefix of the secret",
                USER.to_vec(),
                SECRET.as_bytes()[..SECRET.len() - 1].to_vec(),
            ),
            (
                "secret and one more",
                USER.to_vec(),
                format!("{}0", *SECRET).into_bytes(),
            ),
            (
                "other case",
                USER.to_vec(),
                SECRET.to_ascii_uppercase().into_bytes(),
            ),
            (
                "last character changed",
                USER.to_vec(),
                flipped.into_bytes(),
            ),
            (
                "the secret as the username only",
                SECRET.as_bytes().to_vec(),
                USER.to_vec(),
            ),
            ("no username", Vec::new(), SECRET.as_bytes().to_vec()),
        ];
        for (name, user, password) in cases {
            let mut s = connect(&l).await;
            let (method, status) = login_as(&mut s, &user, &password).await;
            assert_eq!(method, [5, 2], "{name}");
            assert_eq!(status, FAILURE, "{name}");
            assert!(ends_silently(&mut s).await, "{name}");
        }

        // A sub-negotiation of another version is closed on, unanswered.
        let mut s = connect(&l).await;
        s.write_all(&[5, 1, 2]).await.unwrap();
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.unwrap();
        s.write_all(&[2, 1, b'u', 1, b'p']).await.unwrap();
        assert!(ends_silently(&mut s).await);

        assert!(d.dialed().is_empty(), "{:?}", d.dialed());
        // The right password still gets through afterwards.
        let mut s = connect(&l).await;
        let (_, head) = socks5(&mut s, &domain(ALLOWED), 80, 1).await;
        assert_eq!(head[1], REP_SUCCEEDED);
    }

    #[tokio::test]
    async fn the_username_is_the_isolation_key_of_the_dial() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        let long_key = vec![b'k'; 255];
        let odd_key = vec![0xff, 0x00, 0xc3, 0x28];
        let keys: Vec<&[u8]> = vec![b"key-a", b"key-b", b"key-a", &long_key, &odd_key];
        for key in &keys {
            let mut s = connect(&l).await;
            let (_, head) = socks5_as(&mut s, key, &domain(ALLOWED), 80, 1).await;
            assert_eq!(head[1], REP_SUCCEEDED);
        }
        // Each dial carries its connection's username, byte for byte; different keys reach the
        // dialer as different keys, which is what `TorDialer` turns into different circuits.
        let want: Vec<Vec<u8>> = keys.iter().map(|k| k.to_vec()).collect();
        assert_eq!(d.isolations(), want);
        assert_ne!(d.isolations()[0], d.isolations()[1]);
    }

    #[tokio::test]
    async fn refused_targets_are_never_dialled_whoever_asks() {
        // The allow-list holds for an authenticated client too, under any username.
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        let mut s = connect(&l).await;
        let (_, head) = socks5_as(&mut s, b"key-a", &domain("example.com"), 80, 1).await;
        assert_eq!(head[1], REP_NOT_ALLOWED);
        assert!(d.dialed().is_empty());
    }

    #[tokio::test]
    async fn garbage_and_silence_do_not_dial_or_hang_the_listener() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        let mut s = connect(&l).await;
        s.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut sink = Vec::new();
        // The proxy closes on a protocol error.
        let _ = s.read_to_end(&mut sink).await;
        assert!(d.dialed().is_empty());
        // The listener still serves a good request afterwards.
        let mut s = connect(&l).await;
        let (_, head) = socks5(&mut s, &domain(ALLOWED), 80, 1).await;
        assert_eq!(head[1], REP_SUCCEEDED);
    }

    #[tokio::test]
    async fn binds_loopback_only_on_distinct_ports() {
        let d = FakeDialer::new(1);
        let a = listener(&d).await;
        let b = listener(&d).await;
        assert_ne!(a.port(), b.port());
        assert!(a.addr.ip().is_loopback() && a.addr.is_ipv4());
    }

    #[tokio::test]
    async fn closing_a_listener_stops_accepting_and_ends_open_connections() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        let port = l.port();
        let mut open = connect(&l).await;
        let (_, head) = socks5(&mut open, &domain(ALLOWED), 80, 1).await;
        drain_reply_tail(&mut open, head[3]).await;
        l.shutdown().await;
        // The open stream is cut: a read ends (EOF or reset) instead of waiting for the echo task.
        let mut sink = Vec::new();
        let _ = open.read_to_end(&mut sink).await;
        // New connections are refused: the port is closed.
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_err());
    }

    /// Greeting and credentials as `USER` with the right password; whether the listener answered
    /// both with a success (a closed connection, a reset or a refusal is `false`).
    async fn logs_in(l: &SocksListener) -> bool {
        let mut s = connect(l).await;
        if s.write_all(&[5, 1, 2]).await.is_err() {
            return false;
        }
        let mut method = [0u8; 2];
        if s.read_exact(&mut method).await.is_err() || method != [5, 2] {
            return false;
        }
        let mut auth = vec![1, u8::try_from(USER.len()).unwrap()];
        auth.extend_from_slice(USER);
        auth.push(u8::try_from(SECRET.len()).unwrap());
        auth.extend_from_slice(SECRET.as_bytes());
        if s.write_all(&auth).await.is_err() {
            return false;
        }
        let mut status = [0u8; 2];
        s.read_exact(&mut status).await.is_ok() && status == [1, 0]
    }

    /// Poll `logs_in` until it succeeds; panics after 5 s.
    async fn logs_in_eventually(l: &SocksListener, what: &str) {
        for _ in 0..500 {
            if logs_in(l).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for: {what}");
    }

    #[tokio::test]
    async fn authenticated_connections_over_the_cap_are_closed() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        // Hold MAX_CONNECTIONS authenticated connections open (each waits to send its request).
        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let mut s = connect(&l).await;
            login(&mut s, USER).await;
            held.push(s);
        }
        // One more gets the method reply, as every stranger does, and is then closed unanswered:
        // no success for the credentials, whose reply would claim a place the listener has not got.
        let mut extra = connect(&l).await;
        extra.write_all(&[5, 1, 2]).await.unwrap();
        let mut method = [0u8; 2];
        extra.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 2]);
        let mut auth = vec![1, 1, b'u', u8::try_from(SECRET.len()).unwrap()];
        auth.extend_from_slice(SECRET.as_bytes());
        extra.write_all(&auth).await.unwrap();
        assert!(ends_silently(&mut extra).await);

        // A place frees up when a held connection ends.
        drop(held.pop());
        logs_in_eventually(&l, "a place of the authenticated cap").await;
        assert!(d.dialed().is_empty());
    }

    #[tokio::test]
    async fn refused_connections_do_not_use_up_the_authenticated_cap() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        // Far more strangers than the cap, one after the other: none of them keeps a place.
        for _ in 0..MAX_CONNECTIONS * 3 {
            let mut s = connect(&l).await;
            let (_, status) = login_as(&mut s, USER, wrong_secret().as_bytes()).await;
            assert_eq!(status, [1, 1]);
            let mut s = connect(&l).await;
            s.write_all(&[4, 1, 0, 80, 93, 184, 216, 34, 0])
                .await
                .unwrap();
            assert!(ends_silently(&mut s).await);
        }
        // Every place of the cap is still there for the app.
        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let mut s = connect(&l).await;
            login(&mut s, USER).await;
            held.push(s);
        }
        assert!(!logs_in(&l).await, "the cap is MAX_CONNECTIONS");
    }

    #[tokio::test]
    async fn silent_strangers_do_not_keep_a_login_out() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        // Connections that are served already.
        let mut served = Vec::new();
        for i in 0..4u8 {
            let mut s = connect(&l).await;
            let (_, head) = socks5_as(&mut s, &[i + 1], &domain(ALLOWED), 80, 1).await;
            assert_eq!(head[1], REP_SUCCEEDED);
            drain_reply_tail(&mut s, head[3]).await;
            served.push(s);
        }
        // Strangers that send nothing take every pre-auth place.
        let mut silent = Vec::new();
        for _ in 0..MAX_PREAUTH {
            silent.push(connect(&l).await);
        }
        // A client that logs in at once is served: it takes the place of the oldest stranger.
        assert!(logs_in(&l).await, "a login while strangers hold the places");
        assert!(
            ends_silently(&mut silent[0]).await,
            "the oldest stranger is cut"
        );
        // Only that one: the others have not been in the way of anybody. (A short wait each: the
        // whole probe stays well inside AUTH_TIMEOUT.)
        let mut probe = [0u8; 1];
        for s in &mut silent[1..] {
            let read = tokio::time::timeout(Duration::from_millis(1), s.read(&mut probe)).await;
            assert!(read.is_err(), "a younger stranger is still open");
        }
        // The served connections do not notice: they still pump.
        for s in &mut served {
            s.write_all(b"ping").await.unwrap();
            let mut got = vec![0u8; "echo:allowed.onion\nping".len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, b"echo:allowed.onion\nping");
        }
        // Logins keep working however long the strangers stay: one flood of connections after
        // another does not lock the app out.
        for _ in 0..MAX_PREAUTH * 2 {
            silent.push(connect(&l).await);
        }
        assert!(
            logs_in(&l).await,
            "a login after more strangers than places"
        );
    }

    #[tokio::test]
    async fn an_authenticated_connection_is_never_evicted() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        let mut served = connect(&l).await;
        let (_, head) = socks5(&mut served, &domain(ALLOWED), 80, 1).await;
        assert_eq!(head[1], REP_SUCCEEDED);
        drain_reply_tail(&mut served, head[3]).await;
        // Far more strangers than places arrive after it, each one evicting the oldest.
        let mut silent = Vec::new();
        for _ in 0..MAX_PREAUTH * 3 {
            silent.push(connect(&l).await);
        }
        assert!(logs_in(&l).await);
        served.write_all(b"ping").await.unwrap();
        let mut got = vec![0u8; "echo:allowed.onion\nping".len()];
        served.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"echo:allowed.onion\nping");
    }

    #[tokio::test]
    async fn pre_auth_places_go_to_the_newest_and_come_back_on_drop() {
        let places = PreAuthPlaces::new(2);
        let quick = Duration::from_millis(20);
        let mut a = places.take();
        let mut b = places.take();
        assert_eq!(places.held(), 2);
        // The third connection evicts the oldest, and only it.
        let mut c = places.take();
        assert_eq!(places.held(), 2);
        assert!(tokio::time::timeout(quick, a.evicted()).await.is_ok());
        assert!(tokio::time::timeout(quick, b.evicted()).await.is_err());
        assert!(tokio::time::timeout(quick, c.evicted()).await.is_err());
        // The evicted one leaving gives nothing back; a held one leaving does.
        drop(a);
        assert_eq!(places.held(), 2);
        drop(b);
        assert_eq!(places.held(), 1);
        // With a free place nobody is evicted.
        let mut d = places.take();
        assert_eq!(places.held(), 2);
        assert!(tokio::time::timeout(quick, c.evicted()).await.is_err());
        assert!(tokio::time::timeout(quick, d.evicted()).await.is_err());
        drop((c, d));
        assert_eq!(places.held(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stranger_that_stays_silent_is_cut_after_the_auth_timeout() {
        let d = FakeDialer::new(1);
        let l = listener(&d).await;
        let mut silent = connect(&l).await;
        // Half a greeting, then nothing.
        silent.write_all(&[5]).await.unwrap();
        tokio::time::sleep(AUTH_TIMEOUT + Duration::from_secs(1)).await;
        assert!(ends_silently(&mut silent).await);
        // The same for a client that greets, is answered and never sends its credentials.
        let mut stalled = connect(&l).await;
        stalled.write_all(&[5, 1, 2]).await.unwrap();
        let mut method = [0u8; 2];
        stalled.read_exact(&mut method).await.unwrap();
        tokio::time::sleep(AUTH_TIMEOUT + Duration::from_secs(1)).await;
        assert!(ends_silently(&mut stalled).await);
        assert!(d.dialed().is_empty());
    }

    /// A dialer whose dial never finishes; `pending` counts the dials that are still alive (a
    /// dropped dial future decrements it).
    struct HangDialer {
        pending: Arc<AtomicUsize>,
    }
    struct Pending(Arc<AtomicUsize>);
    impl Drop for Pending {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    impl HangDialer {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                pending: Arc::new(AtomicUsize::new(0)),
            })
        }
        fn pending(&self) -> usize {
            self.pending.load(Ordering::SeqCst)
        }
    }
    impl Dialer for HangDialer {
        fn dial(&self, _host: &str, _isolation: &[u8]) -> DialFuture {
            self.pending.fetch_add(1, Ordering::SeqCst);
            let guard = Pending(self.pending.clone());
            Box::pin(async move {
                let _guard = guard;
                std::future::pending().await
            })
        }
        fn client_id(&self, _isolation: &[u8]) -> Option<usize> {
            Some(0)
        }
    }

    /// Poll `f` every 10 ms until it holds; panics after 5 s.
    async fn eventually(what: &str, f: impl Fn() -> bool) {
        for _ in 0..500 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for: {what}");
    }

    /// SOCKS5 login and CONNECT to the allowed host; the reply is not read.
    async fn send_connect(s: &mut TcpStream) {
        login(s, USER).await;
        let mut r = vec![5, 1, 0];
        r.extend_from_slice(&domain(ALLOWED));
        r.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&r).await.unwrap();
    }

    fn hang_listener(d: &Arc<HangDialer>, timeout: Duration) -> SocksListener {
        let std_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        spawn_listener(
            TcpListener::from_std(std_listener).unwrap(),
            addr,
            d.clone(),
            &allow(),
            secret(),
            None,
            timeout,
        )
    }

    #[tokio::test]
    async fn a_dial_is_dropped_when_the_client_hangs_up() {
        let d = HangDialer::new();
        let l = hang_listener(&d, DIAL_TIMEOUT);
        let mut s = connect(&l).await;
        send_connect(&mut s).await;
        eventually("dial started", || d.pending() == 1).await;
        drop(s);
        eventually("dial dropped", || d.pending() == 0).await;
    }

    #[tokio::test]
    async fn hung_up_dials_give_their_permits_back() {
        let d = HangDialer::new();
        let l = hang_listener(&d, DIAL_TIMEOUT);
        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let mut s = connect(&l).await;
            send_connect(&mut s).await;
            held.push(s);
        }
        eventually("every dial started", || d.pending() == MAX_CONNECTIONS).await;
        // At the cap: the next connection is closed once it has authenticated, unanswered.
        assert!(!logs_in(&l).await);

        held.clear();
        eventually("dials dropped", || d.pending() == 0).await;
        // Permits are back: a new connection is served again.
        logs_in_eventually(&l, "the permits of the dropped dials").await;
    }

    #[tokio::test]
    async fn a_dial_that_never_finishes_is_answered_host_unreachable() {
        const REP_HOST_UNREACHABLE: u8 = 4;
        let d = HangDialer::new();
        let l = hang_listener(&d, Duration::from_millis(200));
        let mut s = connect(&l).await;
        let (_, head) = socks5(&mut s, &domain(ALLOWED), 80, 1).await;
        assert_eq!(head[1], REP_HOST_UNREACHABLE);
        assert_eq!(d.pending(), 0);
    }

    #[tokio::test]
    async fn bytes_sent_while_the_dial_is_pending_reach_the_upstream() {
        let d = FakeDialer::with_delay(1, Duration::from_millis(300));
        let l = listener(&d).await;
        let mut s = connect(&l).await;
        send_connect(&mut s).await;
        // Pipelined before the reply.
        s.write_all(b"early").await.unwrap();
        let mut head = [0u8; 4];
        s.read_exact(&mut head).await.unwrap();
        assert_eq!(head[1], REP_SUCCEEDED);
        drain_reply_tail(&mut s, head[3]).await;
        let mut got = vec![0u8; "echo:allowed.onion\nearly".len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"echo:allowed.onion\nearly");
    }

    /// An acceptor that fails its first `failures` calls, then behaves like the real listener.
    struct FlakyAcceptor {
        inner: TcpListener,
        failures: AtomicUsize,
    }
    impl Accept for FlakyAcceptor {
        // Not `async fn`: the returned future must be named `Send`, as in the trait.
        #[allow(clippy::manual_async_fn)]
        fn accept(&self) -> impl Future<Output = io::Result<TcpStream>> + Send {
            async move {
                let left = self.failures.load(Ordering::SeqCst);
                if left > 0 {
                    self.failures.store(left - 1, Ordering::SeqCst);
                    return Err(io::Error::from_raw_os_error(24)); // EMFILE
                }
                Accept::accept(&self.inner).await
            }
        }
    }

    #[tokio::test]
    async fn accept_errors_do_not_end_the_listener() {
        let d = FakeDialer::new(1);
        let inner = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = inner.local_addr().unwrap();
        let acceptor = FlakyAcceptor {
            inner,
            failures: AtomicUsize::new(3),
        };
        let l = spawn_listener(
            acceptor,
            addr,
            d.clone(),
            &allow(),
            secret(),
            None,
            DIAL_TIMEOUT,
        );
        // Let the loop hit its failures first, then it must still be alive and serving.
        tokio::time::sleep(ACCEPT_BACKOFF * 4).await;
        assert!(l.is_alive());
        let mut s = connect(&l).await;
        let (_, head) = socks5(&mut s, &domain(ALLOWED), 80, 1).await;
        assert_eq!(head[1], REP_SUCCEEDED);
        assert!(l.is_alive());
    }
}
