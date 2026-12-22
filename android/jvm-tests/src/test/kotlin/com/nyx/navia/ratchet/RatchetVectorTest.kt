package com.nyx.navia.ratchet

import java.io.File
import java.security.MessageDigest
import java.util.Base64
import kotlin.reflect.KClass
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import uniffi.navia_core.RatchetEngine
import uniffi.navia_core.RatchetException
import uniffi.navia_core.RatchetMessageKind
import uniffi.navia_core.ratchetIsPreKey
import uniffi.navia_core.ratchetKemHash
import uniffi.navia_core.ratchetMessageKind
import uniffi.navia_core.ratchetPreKeySessionId

/**
 * Replays `ratchet-v3.json`, the file navia-ratchet's, navia-core's, navia-wasm's and the Swift
 * package's tests replay, through the generated Kotlin bindings: every message decrypts to its
 * plaintext in delivery order, each from the receiver's state blob the file records, with the
 * post-quantum epoch the file records for the session after it, and every negative case throws the
 * [RatchetException] subclass of its code with the code as its message.
 */
class RatchetVectorTest {
    private val vectors = JSONObject(File(System.getProperty("ratchet.vectors")!!).readText())

    private fun JSONObject.bytes(key: String): ByteArray = Base64.getDecoder().decode(getString(key))

    private fun JSONObject.bytesOrNull(key: String): ByteArray? =
        if (isNull(key)) null else bytes(key)

    private fun JSONArray.objects(): List<JSONObject> = List(length()) { getJSONObject(it) }

    private val pickleKey = vectors.bytes("pickle_key")
    private val sessionId = vectors.getString("session_id")

    @Test
    fun everyMessageOfTheFileDecryptsThroughTheBindings() {
        assertEquals(3, vectors.getInt("version"))
        val aliceIk = vectors.bytes("alice_ik")
        RatchetEngine(pickleKey).use { engine ->
            assertArrayEquals(aliceIk, engine.identityKey(vectors.bytes("alice_account")))
            assertArrayEquals(vectors.bytes("bob_ik"), engine.identityKey(vectors.bytes("bob_account")))
            assertEquals(sessionId, engine.sessionId(vectors.bytes("alice_session")))

            val messages = vectors.getJSONArray("messages").objects()
            assertTrue(messages.size >= 6)
            messages.forEachIndexed { n, step ->
                val ct = step.bytes("ct")
                val preKey = step.getString("kind") == "pre_key"
                assertEquals("message $n", preKey, ratchetIsPreKey(ct))
                assertEquals(
                    "message $n",
                    if (preKey) RatchetMessageKind.PRE_KEY else RatchetMessageKind.NORMAL,
                    ratchetMessageKind(ct),
                )
                if (preKey) assertEquals("message $n", sessionId, ratchetPreKeySessionId(ct))

                val session: ByteArray
                val plaintext: ByteArray
                if (n == 0) {
                    // Bob's account, the first pre-key message, with Alice's identity key pinned.
                    assertEquals("alice", step.getString("from"))
                    val inbound = engine.acceptInbound(step.bytes("state"), aliceIk, ct)
                    assertArrayEquals(aliceIk, inbound.peerIk)
                    session = inbound.session
                    plaintext = inbound.plaintext
                } else {
                    val decrypted = engine.decrypt(step.bytes("state"), ct)
                    session = decrypted.session
                    plaintext = decrypted.plaintext
                }
                assertEquals("message $n", sessionId, engine.sessionId(session))
                assertEquals("epoch after message $n", step.getInt("epoch").toUInt(), engine.sessionPqEpoch(session))
                assertArrayEquals("message $n", step.bytes("plaintext"), plaintext)
            }
        }
    }

    @Test
    fun theBundleOfTheFileHashesToKhAndStartsASessionBobAccepts() {
        val kem = vectors.bytes("bob_kem")
        assertEquals(1184, kem.size)
        // The platform's own SHA-256 and the library's helper both give kh.
        assertArrayEquals(vectors.bytes("kh"), MessageDigest.getInstance("SHA-256").digest(kem))
        assertArrayEquals(vectors.bytes("kh"), ratchetKemHash(kem))
        RatchetEngine(pickleKey).use { engine ->
            val session = engine.startOutbound(
                vectors.bytes("alice_account"),
                vectors.bytes("bob_ik"),
                vectors.bytes("bob_otk"),
                kem,
                vectors.getInt("bob_caps").toUByte(),
            )
            val sent = engine.encrypt(session, "fresh".toByteArray())
            val got = engine.acceptInbound(vectors.bytes("bob_account"), vectors.bytes("alice_ik"), sent.ct)
            assertEquals("fresh", String(got.plaintext))
        }
    }

    @Test
    fun everyNegativeCaseThrowsItsExceptionWithItsCode() {
        val cases = vectors.getJSONArray("negative").objects()
        assertTrue(cases.size >= 5)
        for (case in cases) {
            val name = case.getString("name")
            val expect = case.getString("expect")
            val key = case.bytesOrNull("pickle_key") ?: pickleKey
            val error = RatchetEngine(key).use { engine ->
                try {
                    when (val op = case.getString("op")) {
                        // A missing pinned_ik is the null of ByteArray?
                        "accept_inbound" ->
                            engine.acceptInbound(case.bytes("state"), case.bytesOrNull("pinned_ik"), case.bytes("ct"))
                        "decrypt" -> engine.decrypt(case.bytes("state"), case.bytes("ct"))
                        else -> fail("$name: unknown op $op")
                    }
                    fail("$name: no error")
                    null
                } catch (e: RatchetException) {
                    e
                }
            }!!
            assertTrue("$name: ${error::class.simpleName}", exceptionClass(expect).isInstance(error))
            // The message an app reads is the code, not a Debug rendering of the variant.
            assertEquals(name, expect, error.message)
        }
    }

    @Test
    fun theFileStillNamesTheCodesTheAppsBranchOn() {
        val codes = vectors.getJSONArray("negative").objects().map { it.getString("expect") }
        for (code in listOf("duplicate", "missing_one_time_key", "mismatched_identity_key", "bad_mac", "bad_pickle")) {
            assertTrue("no negative vector for $code", code in codes)
        }
    }

    @Test
    fun aKeyOfTheWrongLengthIsAnInvalidArgumentWithItsCode() {
        try {
            RatchetEngine(ByteArray(31)).close()
            fail("a 31-byte pickle key was accepted")
        } catch (e: RatchetException.InvalidArgument) {
            assertEquals("invalid_argument", e.message)
        }
    }

    @Test
    fun aFreshHandshakeRoundTripsThroughTheBindings() {
        RatchetEngine(pickleKey).use { engine ->
            val alice = engine.bundle(engine.newAccount())
            val bob = engine.bundle(engine.newAccount())
            assertFalse(alice.ik.contentEquals(bob.ik))
            assertEquals(1184, bob.kem.size)

            val outbound = engine.startOutbound(alice.account, bob.ik, bob.otk, bob.kem, bob.caps)
            val sent = engine.encrypt(outbound, "hello".toByteArray())
            assertTrue(ratchetIsPreKey(sent.ct))

            val got = engine.acceptInbound(bob.account, alice.ik, sent.ct)
            assertEquals("hello", String(got.plaintext))
            assertArrayEquals(alice.ik, got.peerIk)

            val reply = engine.encrypt(got.session, "hi".toByteArray())
            val back = engine.decrypt(sent.session, reply.ct)
            assertEquals("hi", String(back.plaintext))
        }
    }

    /** One entry per variant of RatchetError; a code the file adds without a branch here fails. */
    private fun exceptionClass(code: String): KClass<out RatchetException> =
        when (code) {
            "duplicate" -> RatchetException.Duplicate::class
            "gap" -> RatchetException.Gap::class
            "bad_mac" -> RatchetException.BadMac::class
            "missing_one_time_key" -> RatchetException.MissingOneTimeKey::class
            "mismatched_identity_key" -> RatchetException.MismatchedIdentityKey::class
            "non_contributory_key" -> RatchetException.NonContributoryKey::class
            "malformed" -> RatchetException.Malformed::class
            "bad_pickle" -> RatchetException.BadPickle::class
            "internal" -> RatchetException.Internal::class
            "invalid_argument" -> RatchetException.InvalidArgument::class
            else -> throw AssertionError("the file names a code the bindings have no exception for: $code")
        }
}
