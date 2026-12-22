# Android integration

How to put Navia 6.8.0 in a Kotlin app. For the calls themselves see the [API guide](API.md); for
what each exception means see [Error handling](ERROR_HANDLING.md).

## Install

Requirements: `minSdk` 23. The AAR carries `arm64-v8a` and `x86_64`.

```kotlin
dependencies {
    implementation("com.nyx:navia:6.8.0@aar")
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    // Snowflake and webtunnel bridges only (go-pt, a separate gomobile AAR):
    implementation("com.nyx:navia-pt:6.8.0@aar")
}
```

Navia is published as assets of its GitHub releases, which anyone can download without an
account. Add the release repository to `settings.gradle.kts`, limited to the `com.nyx` group:

```kotlin
dependencyResolutionManagement {
    repositories {
        exclusiveContent {
            forRepository {
                ivy {
                    name = "NaviaReleases"
                    url = uri("https://github.com/nyxchat-co/navia/releases/download")
                    patternLayout { artifact("v[revision]/[artifact]-[revision].[ext]") }
                    metadataSources { artifact() }
                }
            }
            filter { includeGroup("com.nyx") }
        }
    }
}
```

There is no POM, so request the AAR itself and pin it: each release carries a `SHA256SUMS` file
(see [Troubleshooting](TROUBLESHOOTING.md#failed-to-resolve-comnyxnaviaxxx)). To build Navia yourself instead, run
`scripts/build-for-android.sh --package`, then
`./gradlew publishAllPublicationsToLocalDirRepository` in `android/`, and point a Maven
repository at `android/build/repo`.

- **JNA:** UniFFI's Kotlin bindings load the native libraries through JNA. Take JNA as its `@aar`
  artifact, which carries `libjnidispatch.so` for Android; the plain JAR does not, and the first
  call then fails with `UnsatisfiedLinkError`. Navia publishes no POM, so JNA is not pulled in
  transitively and there is nothing to exclude, but a library of yours that depends on the JNA JAR
  would put both on the class path: exclude `net.java.dev.jna:jna` from that dependency
  (`exclude(group = "net.java.dev.jna", module = "jna")`) and keep the `@aar` one. The versions this
  release is tested with are in the snippet above.
- **R8:** nothing to add. The AAR ships consumer rules (`android/consumer-rules.pro`) that keep
  `uniffi.**`, which JNA reaches by reflection, and JNA itself, whose AAR carries no rules.
- **16 KB pages:** the native libraries are built 16 KB aligned, so an app that targets Android 15
  needs no extra setting beyond `useLegacyPackaging = false` (the default for new projects).
- **Permissions:** `android.permission.INTERNET` for the mediator connection. Navia itself asks for
  none.
- **Bindings:** the packages `uniffi.navia_core` and `uniffi.navia_tor` are inside the AAR. Do not
  add copies of your own; they would be defined twice.

## Set up

Keep one `DidComInterface` for the life of the process. A second instance on the same file gives
`database is locked`.

```kotlin
object Navia {
    val didcomm = DidComInterface("")   // the path argument is unused

    suspend fun open(context: Context) {
        val path = context.noBackupFilesDir.resolve("navia/navia.db")
            .apply { parentFile?.mkdirs() }.absolutePath
        val seed = SeedStore.get(context)
        try {
            didcomm.open(path, seed)
        } finally {
            seed.fill(0)
        }
    }
}
```

### The seed

`open` takes exactly 32 bytes and needs the same 32 bytes on every launch: they encrypt the store.
Make them once from `SecureRandom`, wrap them with an Android Keystore key, and keep the wrapped
copy in `noBackupFilesDir` so a backup never carries it.

```kotlin
object SeedStore {
    private const val ALIAS = "navia-seed"

    fun get(context: Context): ByteArray {
        val file = context.noBackupFilesDir.resolve("navia-seed.bin")
        val key = keystoreKey()
        if (file.exists()) {
            val blob = file.readBytes()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob.copyOfRange(0, 12)))
            return cipher.doFinal(blob, 12, blob.size - 12)
        }
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        file.writeBytes(cipher.iv + cipher.doFinal(seed))
        return seed
    }

    private fun keystoreKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(
            ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply { init(spec) }.generateKey()
    }
}
```

Lose the seed and the store cannot be opened again. Do not derive it from anything guessable and do
not log it.

## Identity, send, receive

```kotlin
// A DID that names its mediator: the uri is the mediator's origin, the routing key its DID.
val myDid = Navia.didcomm.generateDid("https://mediator.example", listOf(mediatorDid))

suspend fun send(peerDid: String, text: String): PackedFrame {
    val message = DidCommMessage(
        id = UUID.randomUUID().toString(),
        msgType = "https://didcomm.org/basicmessage/2.0/message",
        body = JSONObject().put("content", text).toString(),
        from = myDid,
        to = listOf(peerDid),
        createdTime = null,
    )
    return Navia.didcomm.packRouted(message, myDid, peerDid)
    // Send packed.frame to packed.serviceEndpoint; its ACK or NACK names packed.ackId.
}

suspend fun receive(frame: String): UnpackedMessage? = try {
    Navia.didcomm.unpack(frame)           // from is proven; deduplicate by id
} catch (e: DidCommException.SenderNotProven) {
    null                                      // permanent: acknowledge and drop
} catch (e: DidCommException.Expired) {
    null                                      // permanent: acknowledge, count, do not show
} catch (e: DidCommException.NotYetValid) {
    throw e                                   // clock-dependent: leave for redelivery, with a cap
}
```

`packDirect(message, myDid, mediatorDid)` is for the mediator itself: authcrypt, no forward. The
[error guide](ERROR_HANDLING.md) lists what to do with every exception.

Calls are `suspend` and run on Navia's own runtime, so they do not block the main thread.

## Storage

`insert`, `get`, `update`, `remove`, `insertBatch` and `getBatch` keep entries in the encrypted
store by category and name. Both use letters, digits, `-` and `_` only, so key a contact by an id of
your own, not by its DID.

```kotlin
Navia.didcomm.insertBatch("contacts", contacts.map { KeyValue(it.id, Json.encodeToString(it), null) })
val found = Navia.didcomm.getBatch("contacts", listOf("c1", "c2"))   // missing keys are skipped
```

A batch is one call but not one transaction: entries before a failure stay stored.

## Ratchet sessions

`RatchetEngine` keeps forward secrecy: a hybrid X25519 and ML-KEM-768 handshake, then a Double
Ratchet with a sparse post-quantum ratchet beside it. It is designed to heal a session after a key
compromise, against a quantum attacker too. Envelope version 3. Accounts and sessions are opaque
`ByteArray`s: a call takes the ones it needs and returns new ones, and the app stores each returned
blob before it uses it. Serialise calls per account and per session; one engine may be shared by
every thread.

```kotlin
// 32 random bytes, wrapped by the Keystore like the seed, never in a backup. Zero your copy after.
val engine = RatchetEngine(pickleKey)
val bob = engine.bundle(engine.newAccount())       // store bob.account; publish ik, otk, kem, caps
val session = engine.startOutbound(aliceAccount, bob.ik, bob.otk, bob.kem, bob.caps)
val sent = engine.encrypt(session, "hello".toByteArray())          // store sent.session, send sent.ct
val inbound = engine.acceptInbound(bob.account, null, sent.ct)     // store account and session together
val got = engine.decrypt(sent.session, engine.encrypt(inbound.session, "hi".toByteArray()).ct)
```

A QR code or link carries only `ik`, `otk`, `caps` and `kh = ratchetKemHash(kem)`; the app fetches
`kem` from the mediator and checks it against `kh` before it starts a session. Every failure is a
`RatchetException` whose message is a stable code (`duplicate`, `gap`, `bad_mac`, ...). A failing
call changes nothing. [rust/navia-ratchet/README.md](../rust/navia-ratchet/README.md) has the
semantics of each call and the envelope.

## Health and error logs

`isHealthy()` is a quick storage check and never throws; `checkHealth()` returns a JSON report.
Error logging is off until you call `setErrorLoggingEnabled(true)`; `exportErrorLogs()` then returns
a JSON array with peer DIDs reduced to their method and a short hash prefix. Offer it to the user
when they agree to send a crash report.

## Testing

A JVM test cannot load the Android AAR; run Navia tests as instrumented tests, or on the JVM with
the native library built for the host (`android/jvm-tests` does this for the ratchet). Point `open`
at a file in a temporary directory for a throwaway store.

## Tor for Anonymous Whistles (navia-tor)

Anonymous whistles reach the mediator through Tor. The Tor client is Arti, in a second native
library of the same AAR, `libnavia_tor.so` (its API is in [rust-tor/README.md](../rust-tor/README.md)).
There is no extra dependency: `com.nyx:navia` carries both libraries (since 2.2.0; the 2.1.0 AAR
has `libnavia_core.so` only).

- **ABIs:** `arm64-v8a` and `x86_64`, the ABIs of `libnavia_core.so`. Both libraries are built
  for `minSdk 23`.
- **Size:** 9.2 MiB (arm64-v8a) and 10.3 MiB (x86_64) uncompressed per ABI, about 4.4 MB
  gzipped. The build fails above 11 MiB (arm64-v8a) or 12 MiB (x86_64).
- **16 KB pages:** every LOAD segment of `libnavia_tor.so` is 16 KB aligned, like navia-core's.
  `scripts/verify-tor-android-lib.sh` checks it, with stripping, the system-libraries-only
  `NEEDED` list and the UniFFI exports, on every build, in CI, on the libraries inside the
  assembled AAR and before a release publishes them.
- **Kotlin bindings:** packages `uniffi.navia_core` and `uniffi.navia_tor` are inside the released
  AAR (`classes.jar`); an app must not add its own copies, which would be defined twice. They are
  generated from the libraries, never from the source, so that their API checksums match them.
  `scripts/build-tor-for-android.sh` writes navia-tor's to `android/src/main/java/uniffi/navia_tor`;
  every PR Validation run uploads both sets (`navia-core-kotlin`, `navia-tor-kotlin`, kept 7 days),
  and the release job packs those of the run that built the libraries it publishes, so a library
  and its bindings always come from one build. A mismatch stops the first call with
  `UniFFI API checksum mismatch`.
- **Cleartext for onion hosts only.** Traffic is `ws://<onion>/ws` and `http://<onion>/...` over
  the loopback SOCKS5 port that `open_port` returns; the onion address authenticates the service
  and the circuit encrypts the stream. Keep `cleartextTrafficPermitted` off in the base config of
  `network_security_config.xml` and add one `domain-config` with exactly the onion hosts.
- **State:** `TorConfig.state_dir` and `cache_dir` are `noBackupFilesDir/tor/state` and
  `noBackupFilesDir/tor/cache`.
- **The port wants a password.** Any app on the phone can connect to a loopback port, so every port
  accepts only SOCKS5 with username/password authentication (RFC 1929) and the session's secret as
  the password: `TorManager.proxySecret()` returns it (64 lowercase hex characters, new on every
  `start`, wiped on `stop`; `not_started` without a session). The **username is the isolation
  key** (1 to 255 bytes): connections with different usernames never share a circuit. A client that
  sends no credentials, offers only "no authentication", speaks SOCKS4, or sends a wrong secret is
  refused before Arti is involved. Keep the secret in memory; do not log or persist it.

### SOCKS credentials for OkHttp

OkHttp's own `Authenticator` is for HTTP proxies. For a SOCKS proxy the JDK asks the process-wide
`java.net.Authenticator`, with `requestingProtocol` `"SOCKS5"` and `requestingPort` the proxy's
port, which is unique per isolation key. Register the credentials per port and install one
`Authenticator` for the process:

```kotlin
object TorSocksCredentials : java.net.Authenticator() {
    private val byPort = java.util.concurrent.ConcurrentHashMap<Int, java.net.PasswordAuthentication>()

    fun register(port: Int, isolationKey: String, secret: String) {
        byPort[port] = java.net.PasswordAuthentication(isolationKey, secret.toCharArray())
    }

    fun forget(port: Int) { byPort.remove(port) }

    // Match on the port only: requestingHost is whatever name the JDK made of the proxy address.
    override fun getPasswordAuthentication(): java.net.PasswordAuthentication? =
        if (requestingProtocol == "SOCKS5") byPort[requestingPort] else null
}

// Once, at startup: java.net has one default Authenticator per process.
java.net.Authenticator.setDefault(TorSocksCredentials)

// Per isolation key, after TorManager.start:
val port = manager.openPort(isolationKey).toInt()
TorSocksCredentials.register(port, isolationKey, manager.proxySecret())
val client = OkHttpClient.Builder()
    .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port)))
    .dns(TripwireDns) // a name is never resolved on the phone
    .build()
```

- The username is the isolation key as the app uses it (the same text it passes to `openPort`, in
  UTF-8, at most 255 bytes). Another username on the same port is another set of circuits.
- The secret changes on every `start`: register again after a restart, and build new clients; a
  client that still holds the old secret is refused (`SocketException: SOCKS : authentication
  failed`). `forget` the port when the key is closed.
- The JDK offers both "no authentication" and "username/password" and navia-tor picks the second,
  so the `Authenticator` is always asked. Checked against a navia-tor listener with a JDK 17 client
  (the right secret reaches the SOCKS request, a wrong one fails authentication); Android's
  libcore uses the same OpenJDK SOCKS code, but this repository does not run it on a device.

Build the libraries and the bindings from source (cargo-ndk, the Rust Android targets and an NDK;
`ANDROID_NDK_HOME` or an NDK in the standard location):

```bash
cargo install cargo-ndk --locked
scripts/build-tor-for-android.sh                    # both ABIs, into android/src/main
scripts/build-tor-for-android.sh --abi arm64-v8a    # one ABI
scripts/build-tor-for-android.sh --output DIR       # DIR/jniLibs/<abi>, DIR/java
```

## Pluggable Transports (go-pt)

Snowflake and webtunnel bridges need the transports running inside the app: navia-tor reaches each
as an unmanaged transport on a loopback SOCKS5 port (`PtEndpoint(transport, port)` in `TorConfig`;
see [rust-tor/README.md](../rust-tor/README.md#bridges)). They are Go, in `go-pt/` ([README](../go-pt/README.md)),
built with gomobile into `navia-pt.aar`. That AAR is **not** inside `com.nyx:navia`: the consuming
app takes it as a second artifact, attached to the same GitHub release, at the same
version, through the same repository:

```kotlin
dependencies {
    implementation("com.nyx:navia:6.8.0@aar")
    implementation("com.nyx:navia-pt:6.8.0@aar")
}
```

`com.nyx:navia-pt` is the AAR `scripts/build-pt-android.sh` builds, attached as it is to the
release as `navia-pt-<version>.aar` (there is no POM). The release workflow takes it from the PR
Validation run of the release PR (artifact `android-pt-aar`), checks `libgojni.so` in it with
`scripts/verify-pt-android-lib.sh` and attaches it next to `navia-<version>.aar`. To use a local
build, run the script, then `gradlew publishPtPublicationToLocalDirRepository
-PVERSION_NAME=<version>` in `android/`.

```bash
scripts/build-pt-android.sh                       # go-pt/build/android/navia-pt.aar, both ABIs
scripts/build-pt-android.sh --abi arm64-v8a       # one ABI
scripts/build-pt-android.sh --output DIR          # DIR/navia-pt.aar
```

It needs Go (the version in `go-pt/go.mod`), a JDK, the Android SDK (`ANDROID_HOME`) and an NDK
(`ANDROID_NDK_HOME`), and the Go module proxy. gomobile and gobind are installed at the version in
`go-pt/go.mod`.

- **API:** class `com.nyx.navia.pt.naviapt.Naviapt` (`startSnowflake(SnowflakeConfig?)`,
  `startWebtunnel()`, `stop(String)`, `stopAll()`, `port(String)`, `state(String)`,
  `lastError(String)`, `setLogSink(LogSink?)`; Go `int` is `long`). Start a transport first, pass
  `port` to navia-tor as the endpoint of the same transport name, then start the Tor manager. A
  restart gives a new port and needs a Tor manager restart with it.
- **ABIs and API level:** `arm64-v8a` and `x86_64`, `minSdk 23`. `libgojni.so` is about 18.3 MB
  (arm64-v8a) and 20.7 MB (x86_64) uncompressed, 6.4 and 7.2 MB gzipped.
- **16 KB pages:** every LOAD segment is 16 KB aligned. `scripts/verify-pt-android-lib.sh` checks it
  on every build, with stripping, the system-libraries-only `NEEDED` list, the JNI exports, the
  absence of builder paths and the size budget (20.2 MB arm64-v8a, 22.8 MB x86_64).
- **ProGuard/R8:** the rules (`-keep class go.**`, `-keep class com.nyx.navia.pt.**`) ship inside the
  AAR.
- **One gomobile library per app:** the native library is always `libgojni.so` and the Java package
  `go`, so an app cannot hold a second gomobile AAR.
- **Logging:** nothing is logged unless the app calls `setLogSink`; a sink is for debugging.
- **Licences:** the modules in [go-pt/LICENSES.md](../go-pt/LICENSES.md) belong in the app's open-source
  notices.