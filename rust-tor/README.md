# navia-tor

Arti (the Rust Tor client) inside navia, for anonymous whistles. The apps do not link Arti
themselves: they talk to **isolated, allow-listed loopback SOCKS5 ports** that this crate opens (and
that only a client holding the session's secret may use), and reuse their existing OkHttp and URLSession stacks over them. The crate also solves the proof of work
a whistle account needs for its first AUTH. It holds no Nyx keys.

It is its own cargo workspace with its own `Cargo.lock`. Do not add it to `navia/rust`: Arti's
directory manager needs `libsqlite3-sys 0.38` and navia-core's askar tree locks `0.30.1`, and cargo
allows one `links = "sqlite3"` package per graph.

## API (UniFFI namespace `navia_tor`)

| Call | What it does |
|---|---|
| `TorManager()` | A manager with no session; status `Off`. |
| `start(config)` (async) | Validates the config, creates the Arti client, starts bootstrapping in the background, returns. Errors leave nothing started. |
| `status()` | `Off`, `Bootstrapping(pct)`, `Ready` or `Stalled(reason)`. |
| `set_status_listener(listener?)` | `StatusListener.on_status(status)` on each change; a new listener gets the current status at once. Delivery is coalesced and never re-entrant, so a listener may call back into the manager. |
| `open_port(key)` (async) | Loopback port of the SOCKS5 listener for an isolation key. One isolated Arti client per key; the same key returns the same port until closed. At most 64 ports. |
| `proxy_secret()` | The password every SOCKS5 connection must present: 64 lowercase hex characters, new on every `start`, wiped on `stop`/`wipe`. `not_started` without a session. See [The SOCKS port](#the-socks-port). |
| `close_port(key)` | Closes the listener and cuts its open connections. |
| `set_dormant(bool)` | Soft-dormant on background, wake on resume. No-op without a session. |
| `stop()` (async) | Aborts every task and listener, drops the client, shuts the session's runtime down. State on disk is kept; `start` works again. Runs to completion on its own thread: dropping the future (a cancelled coroutine) does not interrupt it, and a later `start` waits for it. |
| `wipe()` (async) | `stop`, then deletes the state and cache directories of the last `start`. No file or directory of either is left. Idempotent. Like `stop`, it completes even if the future is dropped. |
| `wipe_paths(state, cache)` (async) | The same for a fresh process that has not started Tor (panic wipe, "reset Tor"); `wipe()` cannot know the directories then and returns `not_configured`. |
| `pow_solve(nonce, did, bits, cancel)` (async) | Smallest `n` for the whistle-account challenge. Cancel with `PowCancel.cancel()` or by dropping the future. |
| `pow_verify(nonce, did, bits, n)` | Checks a proof. |
| `builtin_snowflake_bridge_lines()` | The built-in Snowflake lines (CDN77 and AMP cache rendezvous) for `TorConfig.bridge_lines`. |

`pow_solve` takes an explicit `PowCancel` token: a cancelled Kotlin coroutine frees the future, but
a Swift task does not wake a pending poll, so the token is the portable way to stop it.

`TorConfig { state_dir, cache_dir, onion_hosts, bridge_lines, pt_endpoints[{transport, port}] }`

- Both directories are absolute, different from each other and dedicated to Tor. Android:
  `noBackupFilesDir/tor/{state,cache}`; iOS: Application Support, excluded from backup.
- `onion_hosts`: one to eight v3 `.onion` names (length, base32, version and checksum are checked at
  `start`; names are lowercased).
- Arti's fs-mistrust permission checks are relaxed (`dangerously_trust_everyone`): the app sandbox is
  already private, and the owner/mode checks can reject Android directories.

### Errors

`TorError` is a flat enum: no variant carries data, and its `Display` text is its stable code
(`invalid_config`, `invalid_onion_host`, `invalid_bridge_line`, `unsupported_transport`,
`invalid_pt_endpoint`, `missing_pt_endpoint`, `already_started`, `not_started`, `client_init`,
`listener_failed`, `too_many_ports`, `invalid_isolation_key`, `state_io`, `not_configured`,
`invalid_pow_argument`, `pow_cancelled`, `internal`). Arti's own error text can name onion hosts,
bridge addresses or relays, so it is never copied into an error, a status or a log line.
`Stalled(reason)` carries a code too: `offline`, `filtered`, `cant_reach_tor`, `clock_skewed`,
`cant_bootstrap`, `blocked`, `bootstrap_failed`. A stall can clear on its own.

Retry guidance: everything before `client_init` is deterministic (fix the config). `client_init`
usually means another process holds the state directory. `pow_cancelled` is the caller's own doing.

## The SOCKS port

- Binds `127.0.0.1` on an ephemeral port.
- **Authenticated.** Any app on the phone can open a loopback port, so a port serves only a client
  that knows the session's secret (`proxy_secret()`): 256 bits from the OS CSPRNG, in memory only,
  compared in constant time, zeroized and dropped on `stop` and `wipe`, so each `start` has a new
  one and a connection that holds the old one is refused. The client contract:
  - SOCKS5 with the **username/password method** (RFC 1929, method `0x02`). **Password** = the
    secret, as the 64 ASCII characters `proxy_secret()` returned. **Username** = the **isolation
    key**, 1 to 255 bytes, used as raw bytes (UTF-8 text from the apps).
  - Refused before anything reaches Arti: SOCKS4 and SOCKS4a and anything that is not SOCKS5 (the
    connection is closed without a reply); a SOCKS5 greeting that does not offer `0x02`, no-auth
    included (reply `05 FF`, then close); a wrong password or an empty username (reply `01 01`,
    then close); a credentials message of another version (closed without a reply). None of them is
    counted in the 64-connection cap.
  - Wait for the method reply before sending the credentials, and for `01 00` before the request,
    as every SOCKS5 client does.
- **Isolation by username.** The port is one isolated client; inside it every distinct username is
  one more isolated client, so connections with different usernames never share a circuit, and
  neither do two ports. One port holds at most 64 usernames; a connection with a new one past
  that is answered "host unreachable". The apps use the port's own isolation key as the username
  (it is what the one-port-per-key design already keys on), so each OkHttp or URLSession client
  has exactly one username on its port.
- CONNECT only. The target must be a **hostname** (never an IP), **port 80**, and equal
  (case-insensitively, exactly, no subdomain, no suffix match) to one of `onion_hosts`. Everything
  else is answered "not allowed" or "command not supported" and never dialled, so the port cannot
  exit to clearnet. BIND and UDP ASSOCIATE are dropped by the SOCKS parser.
- At most 64 authenticated connections per port (a further one is closed after its credentials,
  without the success reply). Connections that have not authenticated yet are limited separately: at
  most 64 per port, each cut after 3 s. When all 64 are held, a new connection takes the place of the
  oldest one, which is closed. So strangers cannot use up the 64 places, and silent ones cannot keep
  the app out either: its login takes a moment, a stranger holding a place idle is always the oldest.
  What stays possible for a local app: connecting faster than a login takes (64 connections within
  that moment) cuts logins in flight, so the client's connect fails and it retries, and every
  connection costs the listener some CPU. The secret keeps other apps from using the port, not from
  knocking on it. The request after the credentials must arrive within 10 s.
- A listed host dials through that key's isolated client. Whenever the status is not `Ready`
  (never bootstrapped, bootstrapping, stalled) the dial fails at once and the app sees SOCKS "host
  unreachable" (the `WAITING_FOR_TOR` case); it never waits for the bootstrap. A dial that does
  start gives up after 120 s with the same reply, and is dropped as soon as the client hangs up,
  which frees its connection slot.
- A failed `accept` (fd exhaustion, an aborted queued connection) is retried after 100 ms; it does
  not end the listener. If a listener's task is gone anyway, `open_port` for its key binds a fresh
  one (new port, new isolated client) instead of returning the dead port.
- Closing a port, stopping, or dropping the manager aborts the accept task, which aborts every open
  connection of the port.

Carrying traffic: WebSocket `ws://<onion>/ws`, HTTP `http://<onion>/...`. The onion address
authenticates the service and the circuit encrypts end to end. The apps need cleartext exceptions
for exactly the onion hosts (Android `domain-config`, iOS `NSExceptionDomains`).

## Bridges

Only **`snowflake`** (BSD-3-Clause) and **`webtunnel`** (MIT). obfs4 and meek_lite are Lyrebird
transports, and Lyrebird carries GPL-3.0 files; Nyx ships neither. A bridge
line with any other transport, or with none (a plain bridge), is refused with
`unsupported_transport`; the line's remaining syntax is checked by Arti's parser (`invalid_bridge_line`).

- `bridges.enabled` is set exactly when `bridge_lines` is non-empty.
- Every transport used by a line needs a `pt_endpoints` entry (`missing_pt_endpoint`). An endpoint
  is the local SOCKS5 port of a transport the app runs in-process (our own gomobile build of the
  Snowflake and webtunnel clients, not IPtProxy). Arti reaches it as an **unmanaged** transport
  (`proxy_addr` on 127.0.0.1). It never execs a binary: `managed-pts` is not enabled.
- **Who starts the transport:** the app, with go-pt ([go-pt/README.md](../go-pt/README.md)): start
  it, read its port, pass `PtEndpoint { transport, port }`, then start the Tor manager. A restarted
  transport has a new port, so the manager restarts with it.
- **What Arti sends:** SOCKS5 on `127.0.0.1` (tor-ptmgr fixes SOCKS5 and loopback for an unmanaged
  transport). The bridge line's `k=v;k=v` settings go in the RFC 1929 username (first 255 bytes)
  and password (the rest, or one NUL byte), 510 bytes at most (tor-chanmgr `proxied.rs`); go-pt's
  goptlib server parses them. A bridge line with no settings sends no authentication. The CONNECT
  target is the bridge's address and is ignored.
- `BUILTIN_SNOWFLAKE_BRIDGE_LINES` holds four lines of Snowflake v2.15.4, the version go-pt is built
  against, verbatim: the two `Bridge snowflake` lines of `client/torrc` (broker
  `1098762253.rsc.cdn77.org`, fronts `www.cdn77.com,www.phpmyadmin.net`) and the two `# ampcache`
  lines of `client/README.md` (comment mark dropped; broker `snowflake-broker.torproject.net`,
  `ampcache=https://cdn.ampproject.org/`, `front=www.google.com`), the same two bridges reached
  through the AMP cache for networks where the CDN77 front is blocked. The CDN77 lines equal go-pt's
  built-in defaults, which its tests pin to that file. Arguments of a bridge line override go-pt's defaults per connection, so a line
  from an older Snowflake release (the Fastly broker with `front=cdn.sstatic.net` that this
  constant held before) would defeat go-pt's current defaults: re-check all lines on every
  Snowflake bump. The settings of a CDN77 line encode to 384 bytes, those of an AMP cache line to
  409 (limit 510); a line is at most 480 characters (limit 4096).
- go-pt refuses the Snowflake arguments `sqsqueue`, `sqscreds`, `covertdtls-config` and
  `covertdtls-fingerprint`, a `max` outside 1 to 4 and a broker `url` that is not `https`: the first
  group would end the app process through `log.Fatal` in the Snowflake library. A line with them
  gets a SOCKS failure, so the bridge never connects. This crate does not refuse them.

## Proof of work (`pow-v1`)

The mediator's onion listener sends a challenge `nonce` and a difficulty `bits`. The proof is a
counter `n` such that

```
SHA-256( "nyx-pow-1" || nonce || did || n_le64 )
```

has at least `bits` leading zero bits: `"nyx-pow-1"` is the 9 ASCII bytes, `nonce` the 16 raw bytes
of the socket's challenge (the wire form is base64url, the preimage takes the decoded bytes), `did`
the socket's DID as UTF-8 without terminator, and `n_le64` 8 little-endian bytes. Bits count from
the high bit of the first digest byte. The nonce has a fixed length, so the concatenation has no
ambiguous split. Limits: `bits <= 32` (the server's ladder stops at 28), DID 1 to 1024 bytes.

`pow_solve` returns the smallest valid `n`, on up to four threads of its own (no tokio runtime is
needed in the caller). Cost is about `2^bits` hashes. Phone solve times are not measured:
`cargo run --release --example pow_bench -- 20 22 24` prints solve times on
the host, and the same example is the thing to run on a device build.

`tests/vectors/pow-v1.json` pins the layout with digests computed by an independent Python
implementation. It holds `verify` cases (digest and leading-zero count for several counters,
including `2^32`, `2^63` and `u64::MAX`, and a non-ASCII DID) and `solve` cases (smallest `n` for
0 to 16 bits). The mediator replays the same file. This crate's tests replay it through the Rust
functions; the Kotlin and Swift legs of the replay belong to the apps' own tests.

## Privacy rules of the crate

- Nothing is logged; no `tracing` subscriber is installed. Do not install one that prints Arti's
  events below `warn` in release builds.
- No type that holds an onion host, bridge line, DID or nonce derives `Debug`: `TorConfig` prints
  counts, `BridgeLine` prints its transport, `TorError` carries nothing.
- Panics are caught by UniFFI at every export. `TorManager::new` installs a process-wide panic hook
  that prints only `file:line`, at most once per second: `catch_unwind` stops the unwind, not the
  default hook that prints the payload. The hook replaces any earlier one without chaining.
- The isolation key, the proxy secret and the onion hosts live in memory only. The copy of the
  secret that `proxy_secret()` returns belongs to the app: keep it in memory, never log or persist it.

## State

Created on first `start`; deleted by `wipe` (last whistle deleted, panic wipe). `stop` keeps it.

## Build

```sh
# host
cargo test --offline --locked

# Android: libnavia_tor.so per ABI (cargo-ndk, API 23) and the Kotlin bindings, checked for
# 16 KB alignment, stripping, system libraries, UniFFI exports and size
scripts/build-tor-for-android.sh [--abi arm64-v8a|x86_64|all] [--output DIR] [--no-bindings]

# iOS: navia_torFFI.xcframework (dynamic framework, device + simulator, iOS 17) and the Swift bindings
scripts/build-tor-xcframework.sh
```

(from the repository root.) This is how the apps get the library: the AAR carries `libnavia_tor.so` beside `libnavia_core.so`, and the root
`Package.swift` has the `NaviaTor` product. How the apps consume them is in
[ANDROID_INTEGRATION.md](../docs/ANDROID_INTEGRATION.md#tor-for-anonymous-whistles-navia-tor) and
[docs/IOS_INTEGRATION.md](../docs/IOS_INTEGRATION.md#tor-anonymous-whistles). PR Validation
(`.github/workflows/pr-validation.yml`) builds the Android libraries (`tor-tests`, `tor-android-build`,
`android-package`); `scripts/build-mac-assets.sh` builds the iOS framework.

Size budgets (the build fails above them): `libnavia_tor.so` 11 MiB for arm64-v8a, 12 MiB for
x86_64; the iOS binary of a slice 9 MiB. Raise a budget only after finding out why the library grew.

Things the lockfile and build script carry on purpose:

- `libc 0.2.189` and `mio 1.2.2` are pinned (`cargo update -p mio --precise 1.2.2`, then
  `-p libc --precise 0.2.189`). `sysinfo 0.38.4` (via tor-memquota) uses `libc::proc_pidinfo`, which
  libc 0.2.191 gates to macOS only, so iOS builds fail on newer libc. Drop the pins when sysinfo or
  libc is fixed upstream.
- `rustls` is a direct dependency with the `ring` provider, installed before the first client:
  with Arti's `rustls` feature neither ring nor aws-lc-rs is enabled, so the first client would
  panic without a process-level CryptoProvider.
- The iOS script exports `IPHONEOS_DEPLOYMENT_TARGET=17.0`: ring's C objects would otherwise be built
  for the SDK's version and ld warns.
- `build.rs` passes `-Wl,-z,max-page-size=16384` and `-Wl,-z,separate-loadable-segments` on Android
  so `verify-16kb-alignment.sh` passes.
- The release profile is `opt-level = "z"`, fat LTO, one codegen unit, stripped, unwinding kept
  (UniFFI relies on `catch_unwind`).
- `uniffi` is `=0.28.3` without default features, the version navia-core uses. Generate the
  Kotlin and Swift bindings from the built library with navia-core's `uniffi-bindgen` (library
  mode); this crate has no `cli` feature of its own.
- The crate types are `lib`, `staticlib` and `cdylib`. The iOS design ships a dynamic framework
  (the cdylib), not a second Rust staticlib next to navia_core (duplicate std and sqlite symbols).
  `build.rs` gives the iOS cdylib the install name `@rpath/navia_torFFI.framework/navia_torFFI`.

## Tests

`cargo test --offline --locked` is fully offline: SOCKS policy over real loopback sockets with a
counting fake dialer (the SOCKS authentication: no-auth, SOCKS4, wrong passwords and an empty
username refused, the username reaching the dialer as the isolation key, silent and refused
strangers leaving the cap alone, the auth timeout; IP literals, other ports, other commands, the
connection cap), the real manager on an unbootstrapped Arti client (distinct clients and ports per
key, distinct clients per username, the secret new on every start and wiped on stop, port reuse,
port closing, wipe leaves no file, restart, status transitions, `wipe_paths`), bridge-line
parsing, the onion-host checks, the status hub with a recording fake listener (order, coalescing,
re-entrancy, a panicking listener), and the PoW vectors, cancellation and drop. Async exports are
driven by a plain-thread executor, as Kotlin and Swift do, so a hidden tokio-context dependency
panics in the tests.

`tests/network.rs` is `#[ignore]`: it starts a C tor onion service in the container
`navia-tor-onion` (image `navia-tor-onion-test:local`), bootstraps for real, fetches over two
isolation keys with the proxy secret, checks that clearnet is refused on the live port, and wipes.
Build the image once from `tests/support/onion/Dockerfile`:

```sh
docker build -t navia-tor-onion-test:local tests/support/onion
RUN_TOR_NETWORK_TESTS=1 cargo test --offline --locked -- --ignored
```

Examples: `bench` (timings and RSS through the SOCKS port), `socks_proxy` (a port with a
request log and the secret on stdout, for the curl, OkHttp and URLSession probes; curl logs in
with `--socks5-hostname 127.0.0.1:<port> --proxy-user <key>:<secret>`), `pow_bench`.
