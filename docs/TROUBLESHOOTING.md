# Navia Troubleshooting Guide

This guide helps you diagnose and resolve common issues when integrating Navia into mobile applications.

## Table of Contents

- [Installation Issues](#installation-issues)
- [Runtime Errors](#runtime-errors)
- [Performance Problems](#performance-problems)
- [Platform-Specific Issues](#platform-specific-issues)
- [Debugging Techniques](#debugging-techniques)
- [Common Error Messages](#common-error-messages)

## Installation Issues

### Android: "Couldn't find navia_core.so"

**Symptoms:**
```
java.lang.UnsatisfiedLinkError: Couldn't find "libnavia_core.so"
```

**Causes:**
- Missing native libraries for device architecture
- Incorrect AAR packaging

**Solutions:**

1. Check included architectures:
```bash
unzip -l app.apk | grep libnavia_core.so
```

2. The AAR carries `arm64-v8a` and `x86_64` only; a 32-bit device (`armeabi-v7a`, `x86`) cannot load it. To build both ABIs from source:
```bash
scripts/build-for-android.sh --package
```

3. Force specific ABI in build.gradle:
```kotlin
android {
    defaultConfig {
        ndk {
            abiFilters 'arm64-v8a', 'x86_64'
        }
    }
}
```

### "Failed to resolve: com.nyx:navia:x.x.x"

**Causes:**
- The `NaviaReleases` repository is missing from `settings.gradle.kts` (see the
  [Android Integration Guide](ANDROID_INTEGRATION.md))
- The version has no release, or the release has no `navia-<version>.aar` asset
- Network connectivity issues
- A dependency-verification mismatch (the message names the artifact and both hashes)

**Solutions:**

1. Check that the asset exists:
```bash
curl -fsSIL https://github.com/nyxchat-co/navia/releases/download/v6.8.0/navia-6.8.0.aar
```
Downloading needs no token.

2. Compare the hash with the release's `SHA256SUMS`:
```bash
curl -fsSL https://github.com/nyxchat-co/navia/releases/download/v6.8.0/SHA256SUMS
```
A mismatch means the file is not the one the release published. Do not pin the new hash.

3. Build it yourself with `scripts/build-for-android.sh --package` and
`./gradlew publishAllPublicationsToLocalDirRepository` in `android/`, then add a Maven
repository that points at `android/build/repo`.

### iOS: "does not contain binary artifact"

**Symptoms:**
```
error: …/ios/build/navia_coreFFI.xcframework does not contain binary artifact
```

**Cause:** the root `Package.swift` takes `navia_coreFFI.xcframework` from
`ios/build`, a build output that a fresh checkout does not have. A dependency
on the repository by git URL never has it.

**Solution:** build it, then add the checkout by local path:
```bash
scripts/build-xcframework.sh
```
Or wrap the `navia-ios-spm` CI artifact or a release's assets in a package of
your own (see [Installation in the iOS Integration Guide](IOS_INTEGRATION.md#installation)).

### iOS: "UniFFI API checksum mismatch"

**Symptoms:** the app stops at the first Navia call with
```
Fatal error: UniFFI API checksum mismatch: try cleaning and rebuilding your project
```

**Cause:** the Swift bindings (`navia_core.swift`) and the XCFramework come
from different builds. Any change to an exported function, including its doc
comment, moves its checksum.

**Solutions:**

1. Take both from one run of `scripts/build-xcframework.sh`, one
   `navia-ios-spm` artifact or one release.
2. After a Rust change to the FFI, commit the regenerated
   `ios/Navia/Generated` with it; PR Validation fails while the committed copy
   is stale.

### iOS: CocoaPods or `Navia.xcframework`

`Navia.podspec` and the `Navia.framework` that releases up to 1.5.0 attach as
`Navia.xcframework-<version>.zip` are retired: the pod does not link, and the
framework stops the app at launch with dyld's `Library not loaded`. Move to the
Swift package (see [Installation in the iOS Integration Guide](IOS_INTEGRATION.md#installation)).

## Runtime Errors

### Database Initialization Failures

#### "Not initialized"

**Error:** (Swift names shown; in Kotlin the type is `DidCommException` and `GeneralError` is `GeneralException`, likewise `ValidationError`, `DatabaseError`)
```
DidCommError.GeneralError: Not initialized
```

**Cause:** Attempting operations before calling `open()`

**Solution:**
```kotlin
// Always initialize first
val navia = DidComInterface("")
navia.open(dbPath, seed) // Required!

// Now you can use other methods
val did = navia.generateDid(uri, keys)
```

#### "Seed must be exactly 32 bytes"

**Error:**
```
DidCommError.ValidationError: Invalid seed: Seed must be exactly 32 bytes
```

**Solution:**
```kotlin
// Bad: Too short (and 33 bytes or more are refused too)
val seed = "short".toByteArray()

// Good: Exactly 32 bytes
val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }

// Good: Derive from secure source
val seed = SeedStore.get(context) // see the Android guide
```

#### Database Lock Errors

**Error:**
```
DidCommError.DatabaseError: database is locked
```

**Causes:**
- Multiple DidComInterface instances
- Database not properly closed
- Concurrent access without synchronization

**Solutions:**

1. Use singleton pattern:
```kotlin
object NaviaManager {
    val navia by lazy {
        DidComInterface("").also { navia ->
            runBlocking {
                navia.open(getDatabasePath(), getSecureSeed())
            }
        }
    }
}
```

2. Ensure proper cleanup:
```kotlin
override fun onDestroy() {
    super.onDestroy()
    // Database auto-closes, but clear error logs
    lifecycleScope.launch {
        navia.clearErrorLogs()
    }
}
```

### Message Packing/Unpacking Errors

#### "DID cannot be empty"

**Error:**
```
DidCommError.ValidationError: ... DID cannot be empty
```

**Solution:**
```kotlin
// Bad: Empty recipient
val packed = navia.packDirect(message, myDid, "")

// Good: Valid recipient DID
val packed = navia.packDirect(message, myDid, recipientDid)
```

#### "Sender not proven", "Expired" or "Not yet valid"

**Error:**
```
DidCommError.SenderNotProven: Sender not proven
DidCommError.Expired: Expired: ...
DidCommError.NotYetValid: Not yet valid: ...
```

**Causes:**
- `SenderNotProven`: the frame is plaintext, a bare signed message, an anoncrypt envelope around a
  message that is not authcrypted, or an authcrypt message whose `from` is another DID than the
  DID of the key that authcrypted it
- `Expired`: the frame's `expires_time` has passed on this device's clock (a clock set ahead
  expires every frame: check the device clock)
- `NotYetValid`: the frame's `created_time` is more than 24 hours ahead of this device's clock (the
  sender's clock is ahead or this device's is behind)

**Solution:**
`SenderNotProven` is permanent: a redelivery fails the same way, so acknowledge the frame and drop
it. `Expired` is dropped by design, but log it, since a wrong device clock causes it too.
`NotYetValid` clears as the clock advances: leave the frame for redelivery, with a cap per frame,
and do not acknowledge it. `unpack` never returns a message whose sender it could not prove.

#### "Not routable"

**Error:**
```
DidCommError.NotRoutable: Not routable: ...
```

**Cause:** `packRouted` found no routing key or no service in the recipient's DID document, so
no mediator can take the frame.

**Solution:**
Ask the recipient to share a fresh contact, or use `packDirect` for a party you talk to directly.

## Performance Problems

### Slow Operations

#### Slow Database Operations

**Symptoms:**
- Insert/get operations take > 100ms
- UI freezes during operations

**Solutions:**

1. Use batch operations:
```kotlin
// Slow: Individual inserts
contacts.forEach { contact ->
    navia.insert("contacts", contact.id, contact.toJson())
}

// Fast: Batch insert
val batch = contacts.map { contact ->
    KeyValue(contact.id, contact.toJson(), null)
}
navia.insertBatch("contacts", batch)
```

2. Run on IO dispatcher:
```kotlin
viewModelScope.launch(Dispatchers.IO) {
    val result = navia.get("data", "key")
    withContext(Dispatchers.Main) {
        updateUI(result)
    }
}
```

3. Optimize database location:
```kotlin
// Use internal storage for better performance
val dbPath = context.filesDir.resolve("navia/navia.db")
    .apply { parentFile?.mkdirs() }
    .absolutePath
```

#### Memory Issues

**Symptoms:**
- OutOfMemoryError with large messages
- App crashes when processing many messages

**Solutions:**

1. Limit message size:
```kotlin
const val MAX_MESSAGE_SIZE = 64 * 1024 // your own cap, well under the library's 1 MiB

fun validateMessageSize(body: String) {
    require(body.toByteArray().size <= MAX_MESSAGE_SIZE) {
        "Message too large"
    }
}
```

2. Process messages in chunks of a few hundred instead of all at once.

## Platform-Specific Issues

### Android

#### Android 15+ Compatibility

**Issue:** 16KB page size requirement

**Solution:** Navia's libraries are built 16KB-aligned. An app only needs a current Android Gradle Plugin (8.5+) and:
```kotlin
android {
    defaultConfig {
        minSdk = 23 // Minimum supported
    }
}
```

### iOS

## Debugging Techniques

### 1. Export Error Logs

Error logging is off until the app turns it on, so `exportErrorLogs()` returns `[]` before
`setErrorLoggingEnabled(true)`. Peer DIDs never appear in the logs: each is recorded as
`did:<method>:[<8 hex digits>]`, the method and a short hash prefix.

```kotlin
suspend fun debugSystemState() {
    navia.setErrorLoggingEnabled(true) // once, at start-up, if the user agreed to logging

    val isHealthy = navia.isHealthy()
    val errorLogs = navia.exportErrorLogs()
    
    Log.d("NaviaDebug", """
        System healthy: $isHealthy
        Error logs: $errorLogs
    """.trimIndent())
    
    // Send to crash reporting
    FirebaseCrashlytics.getInstance().log(errorLogs)
}
```

### 2. Test with a throwaway database

```kotlin
@Test
fun debugOperation() = runTest {
    val navia = DidComInterface("")
    navia.open(tempDir.resolve("test.db").path, testSeed) // a file in a temp dir
    
    // Reproduce issue...
}
```

## Common Error Messages

### Quick Reference

| Error | Cause | Solution |
|-------|-------|----------|
| "Not initialized" | `open()` not called | Initialize before use |
| "Seed must be exactly 32 bytes" | Seed shorter or longer than 32 bytes | Use a 32-byte seed |
| "database is locked" | Multiple instances | Use singleton |
| "URI cannot be empty", "exceeds maximum length" | Bad service endpoint | Pass a URI of 1 to 2048 characters |
| "DID cannot be empty" | Missing sender or recipient DID | Provide the DID |
| "Message too large" | Body over 1 MiB (the packed frame is capped at 4 MiB) | Reduce size or use references |

### Error Recovery Patterns

```kotlin
class ErrorHandler {
    suspend fun <T> withRetry(
        times: Int = 3,
        delay: Long = 1000,
        block: suspend () -> T
    ): T {
        repeat(times - 1) {
            try {
                return block()
            } catch (e: DidCommException.DatabaseException) {
                delay(delay * (it + 1))
            }
        }
        return block() // Last attempt
    }
    
    fun handleError(error: DidCommException): String {
        return when (error) {
            is DidCommException.ValidationException -> {
                "Please check your input: ${error.message}"
            }
            is DidCommException.DatabaseException -> {
                "Storage error. Please try again."
            }
            is DidCommException.PackingException -> {
                "Failed to encrypt message. Check recipient address."
            }
            is DidCommException.UnpackingException -> {
                "Failed to decrypt message. It may be corrupted."
            }
            else -> {
                "An error occurred: ${error.message}"
            }
        }
    }
}
```

## Getting Help

If you're still experiencing issues:

1. **Check logs**: Use `navia.exportErrorLogs()`
2. **Minimal reproduction**: Create a simple test case
3. **System info**: Include Android version, device, Navia version
4. **Report issue**: https://github.com/nyxchat-co/navia/issues

### Debug Information Template

```kotlin
fun gatherDebugInfo(): String {
    return """
        Navia Version: 6.8.0
        Android Version: ${Build.VERSION.RELEASE}
        Device: ${Build.MANUFACTURER} ${Build.MODEL}
        ABI: ${Build.SUPPORTED_ABIS.joinToString()}
        
        Error Logs:
        ${navia.exportErrorLogs()}
    """.trimIndent()
}
```