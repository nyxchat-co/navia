package com.nyx.navia.tor

import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.navia_tor.TorException
import uniffi.navia_tor.builtinSnowflakeBridgeLines
import uniffi.navia_tor.powVerify

/**
 * The navia_tor half of the desktop jar and natives: the library loads through JNA, and the
 * functions that need no network answer. Bootstrapping Arti is not tested here.
 */
class NaviaTorBindingsTest {
    @Test
    fun builtinBridgeLinesAreSnowflake() {
        val lines = builtinSnowflakeBridgeLines()
        assertTrue(lines.isNotEmpty())
        assertTrue(lines.all { it.startsWith("Bridge snowflake ") })
    }

    @Test
    fun powVerifyChecksTheArguments() {
        val nonce = ByteArray(16)
        // zero required bits: every n is a proof
        assertTrue(powVerify(nonce, "did:peer:test", 0u, 0uL))
        // a nonce that is not 16 bytes is refused
        assertTrue(runCatching { powVerify(ByteArray(3), "did:peer:test", 8u, 0uL) }.exceptionOrNull() is TorException)
    }
}
