# go-pt

The Snowflake and webtunnel pluggable transport clients for Nyx, run inside the app process behind a
loopback SOCKS5 port, built for Android and iOS with gomobile. They are the transports of navia-tor's
bridges ([rust-tor/README.md](../rust-tor/README.md#bridges)): Arti reaches each one as an
**unmanaged** transport (`PtEndpoint { transport, port }`) and never execs a binary.

Only `snowflake` (BSD-3-Clause) and `webtunnel` (MIT). No obfs4, meek, Lyrebird or IPtProxy (Lyrebird
carries GPL-3.0 files). [LICENSES.md](LICENSES.md) lists every module that goes into a build and its
licence; `scripts/check-pt-licenses.sh` fails on anything outside MIT, BSD-2/3-Clause, Apache-2.0,
ISC/0BSD and CC0, and on any GPL, LGPL, AGPL, MPL, EPL, CDDL, EUPL or SSPL notice (also ShareAlike
and Commons Clause terms) in any file, in the usual wordings and in a header wrapped over two lines.
`scripts/test-check-pt-licenses.sh` pins each wording on fixture modules.

The package `naviapt` ports the `main` accept loops of the two upstream clients (Snowflake v2.15.4,
webtunnel v0.0.7; the webtunnel client is `package main` and cannot be imported) on top of goptlib's
SOCKS5 server. It does not speak the managed-transport stdout protocol.

## API

Everything is gomobile-safe (strings, ints, errors, one struct, one callback interface). On Android
the class is `com.nyx.navia.pt.naviapt.Naviapt`; on iOS the functions are `NaviaptStartSnowflake` and
so on.

| Go | Meaning |
|---|---|
| `StartSnowflake(cfg *SnowflakeConfig) (int, error)` | Listen on `127.0.0.1`, ephemeral port; returns the port. `nil` or an empty field takes the built-in default. Running already: returns the same port, ignores `cfg`. |
| `StartWebtunnel() (int, error)` | The same for webtunnel; the bridge comes from each connection's `url` argument. |
| `Stop(transport)`, `StopAll()` | Close the listener and every proxied connection, wait for the handlers (2 s at most). A no-op when stopped. |
| `Port(transport) int` | The port, or 0 unless running. |
| `State(transport) string` | `stopped`, `running` or `failed`. |
| `LastError(transport) string` | `listen_failed`, `accept_failed`, `invalid_config`, `handler_panic` or `""`. |
| `SetLogSink(sink LogSink)` | Debug log lines, scrubbed of IP addresses. `nil` (the default) is off. |
| `DefaultSnowflakeConfig() *SnowflakeConfig` | The built-in configuration. |

`SnowflakeConfig` is `BrokerURL`, `Fronts`, `ICEServers` (comma separated), `AmpCacheURL`,
`UTLSImitate` and `Max` (1 to 4). The defaults are the values of the first `Bridge snowflake` line of
`client/torrc` in Snowflake v2.15.4 (broker `https://1098762253.rsc.cdn77.org/`, fronts
`www.cdn77.com,www.phpmyadmin.net`, eight STUN servers, `hellorandomizedalpn`, max 1);
`TestDefaultsMatchUpstreamTorrc` compares them with that file, so a version bump that changes them
fails the tests. The transport names equal navia-tor's `Transport::name()`.

Errors and `LastError` are fixed codes. They never contain a bridge line, argument, URL, fingerprint
or address.

## What Arti sends

Arti 0.48 (tor-ptmgr `config.rs`, tor-chanmgr `transport/proxied.rs`) connects to an unmanaged
transport with SOCKS5 on loopback, as the pluggable transport specification describes: the bridge
line's `k=v;k=v` settings go in the RFC 1929 username (the first 255 bytes) and password (the rest,
or a single NUL byte), 510 bytes at most; with no settings it offers no authentication. goptlib's
SOCKS server concatenates both and parses the arguments, so a request carries its own configuration
and the Go defaults only fill what the bridge line leaves out. The CONNECT target (the bridge's
dummy address) is ignored.

Snowflake arguments honoured, with upstream's semantics: `url`, `fronts` (else `front`), `ice`,
`ampcache`, `max`, `utls-imitate`, `utls-nosni`, `fingerprint`. Webtunnel: `url` (required, `https`
or `http`, optional port, the path is the upgrade path), `servername`, `cert`.

**Refused with a SOCKS failure** (the listener keeps running):

- Snowflake `sqsqueue`, `sqscreds`, `covertdtls-config`, `covertdtls-fingerprint`. The SQS
  rendezvous code of the library calls `log.Fatal`, which would end the app from a pasted bridge
  line (`client/lib/rendezvous.go`, `rendezvous_sqs.go`); the covert DTLS options are not used.
- Snowflake `max` outside 1 to 4 or not a number; a broker `url` that is empty or not `https://host`
  (an empty one reaches another `log.Fatal`).
- Webtunnel without a usable `url`, with another scheme, or with a `cert` that is not base64.

The listener is open to every app on the device and cannot authenticate (the username and password
are the arguments). A local app can make the client dial a public https host through webtunnel
(loopback, private and link-local targets are dropped) or hold accepts for the 5 s handshake
timeout. That is the exposure of the upstream clients under Tor, and is not fixed here.

## Logging

Nothing leaves the library by default. gomobile copies Go's global logger, stdout and stderr to
logcat (Android) and os_log (iOS), and the Snowflake library logs its broker, ICE servers and SDP
answers through the global logger, so every `Start*` points the logger at `io.Discard` at call time
(gomobile's own `init` runs after this package's and would undo anything set there), and on Android
`os.Stdout` and `os.Stderr` are pointed at `/dev/null`. The package calls none of goptlib's `pt.Log`
or `Cmethod*`. With a `LogSink` set, lines pass through Snowflake's `safelog` scrubber and a bounded
queue (a stuck sink drops lines, it never blocks a transport). The sink is for debugging: a line can
still name the broker or a front domain.

## Lifecycle

1. The app starts the transport(s) it needs and reads `Port()`.
2. It passes `PtEndpoint { transport: "snowflake", port }` to navia-tor's `TorConfig`, then starts
   the Tor manager.
3. A restart of a transport gives a new port, and Arti's configuration holds the old one, so the Tor
   manager restarts with it.
4. iOS may close a listening socket while the app is suspended: the accept loop then ends with
   `State() == "failed"` and `LastError() == "accept_failed"`. The app restarts the transport and Tor
   on resume.

`Stop` closes the SOCKS side of every proxied connection before it returns and waits for the handlers,
for 2 s at most (the accept loop can sit in goptlib's 5 s SOCKS handshake with a silent local client).
It does not wait for the transport's own `Close`: Snowflake's `Close` waits for a broker poll that can
be in flight for as long as the OS connect timeout, so it runs in a goroutine of its own. A broker poll
or a STUN probe that is already running finishes on its own, within about 30 s or longer on a
blackholed front. Do not treat `Stop` as an instant network kill switch.

## Build

```bash
scripts/build-pt-android.sh            # go-pt/build/android/navia-pt.aar
scripts/build-pt-ios.sh                # go-pt/build/ios/NaviaPT.xcframework
scripts/check-pt-licenses.sh --check   # LICENSES.md matches the scan; --write regenerates it
scripts/test-check-pt-licenses.sh      # the copyleft patterns on fixture modules
cd go-pt && go vet ./... && go test -race ./...
```

Both build scripts install gomobile and gobind at the `golang.org/x/mobile` version of `go.mod` (never
`@latest`) and bind from a temporary copy of `go-pt/`, because gomobile records the module's
directory in the binary. `gomobile bind` runs `go list -m all` and `go mod tidy`, which read the `go.mod`
of every module version in the graph, including old versions no package comes from, so the build
needs the Go module proxy or a module cache filled by an online `go mod download all`. Both scripts
check the graph first (`go list -m all`) and say so when it does not resolve. A module cache that
holds placeholder `go.mod` files for such versions fails with a checksum mismatch against `go.sum`;
delete them.

- **Android:** `arm64-v8a` and `x86_64`, API 23, stripped, `-trimpath`, Java package
  `com.nyx.navia.pt`. `-checklinkname=0` is required: pion/transport's interface lookup (through
  `github.com/wlynxg/anet`) links to `net.zoneCache` with `go:linkname`, which the linker refuses
  otherwise. The `-extldflags` give every LOAD segment 16 KB alignment, because Go's linker passes no
  page-size flag and the NDK defaults to 16 KB only from r28.
  `scripts/verify-pt-android-lib.sh` fails the build unless every LOAD segment is 16 KB aligned, the
  library is stripped, needs system libraries only, exports the `Naviapt` JNI symbols, carries no
  builder path and is within its size budget. Measured with Go 1.27.4 and NDK 27.1: 18.3 MB
  (arm64-v8a) and 20.7 MB (x86_64) uncompressed, 6.4 and 7.2 MB gzipped, about 14.4 MB for the AAR
  (both ABIs). The AWS SDK is linked because Snowflake's SQS rendezvous sits in the client package.
- **iOS:** a static `NaviaPT.xcframework` with an `ios-arm64` and an `ios-arm64-simulator` slice
  (no x86_64 simulator, like the other frameworks), iOS 17.0. gomobile writes `MinimumOSVersion
  100.0` into the framework's `Info.plist` on purpose (a SwiftPM workaround); it is left alone. A
  slice is 22.4 MB; an app's linker drops what it does not reach. The app links `resolv`.

## Packaging

`navia-pt.aar` is published as its own Maven artifact, `com.nyx:navia-pt`, at the version of
`com.nyx:navia`; it is not inside the navia AAR, because an app can hold one gomobile library (the
native library is always `libgojni.so`, the Java package `go`). `NaviaPT.xcframework` is a release
asset (`NaviaPT.xcframework-<version>.zip` and its `.checksum`), and is not a target of
`Package.swift`. PR Validation builds the AAR (`pt-android-build`) and runs the host tests and the
licence check (`pt-tests`); `scripts/build-mac-assets.sh` builds the XCFramework. The apps add the modules
of [LICENSES.md](LICENSES.md), with the Apache-2.0 NOTICE files, to their open-source notices.

## Modules

`go.mod` lists the modules that provide packages to a build, as `go mod tidy` does, but it was not
tidied against the network: the module cache it was written from lacked the `go.mod` files of old
module versions that an unpruned dependency (`github.com/golang/mock`, imported by Snowflake's
`sqsclient` mock) asks for. `go.sum` carries the hashes of the Snowflake, webtunnel, goptlib, ptutil
and x/mobile `go.sum` files besides the module cache's. Run `go mod tidy` once with network access
and commit the result. CI runs the go command read-only and checks `go list -m all` and `go mod
verify`, so an incomplete `go.sum` fails the job.
