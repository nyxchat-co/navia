package com.nyx.navia.tor

import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeNotNull
import org.junit.Test
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Environment (set by the harness script):
 *  T1_SOCKS_PORT  loopback port of the navia-tor listener
 *  T1_SOCKS_SECRET  its proxy secret (`TorManager.proxySecret()`), the SOCKS5 password; the username is `t1`
 *  T1_HTTP_HOST   allow-listed onion with the HTTP responder (port 80)
 *  T1_WS_HOST     allow-listed onion with the websocket echo (port 80)
 *  T1_OTHER_HOST  reachable onion that is NOT on the allow-list
 */
class TorSocksOkHttpTest {
    private val port = System.getenv("T1_SOCKS_PORT")?.toIntOrNull()
    private val httpHost = System.getenv("T1_HTTP_HOST")
    private val wsHost = System.getenv("T1_WS_HOST")
    private val otherHost = System.getenv("T1_OTHER_HOST")

    private val secret = System.getenv("T1_SOCKS_SECRET")

    init {
        // The JDK asks the process-wide Authenticator for a SOCKS5 proxy's credentials.
        java.net.Authenticator.setDefault(object : java.net.Authenticator() {
            override fun getPasswordAuthentication(): java.net.PasswordAuthentication? =
                if (requestingProtocol == "SOCKS5" && secret != null) {
                    java.net.PasswordAuthentication("t1", secret.toCharArray())
                } else {
                    null
                }
        })
    }

    private val dnsCalls = CopyOnWriteArrayList<String>()
    private val throwingDns = object : Dns {
        override fun lookup(hostname: String): List<java.net.InetAddress> {
            dnsCalls += hostname
            throw UnknownHostException("DNS must never be used for onion traffic: $hostname")
        }
    }

    private fun client() = OkHttpClient.Builder()
        .proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress.createUnresolved("127.0.0.1", port!!)))
        .dns(throwingDns)
        .connectTimeout(90, TimeUnit.SECONDS)
        .readTimeout(90, TimeUnit.SECONDS)
        .build()

    @Test
    fun httpGetThroughSocksNeverCallsDns() {
        assumeNotNull(port, secret, httpHost)
        client().newCall(Request.Builder().url("http://$httpHost/").build()).execute().use { r ->
            assertEquals(200, r.code)
            assertEquals("hello-from-t1\n", r.body!!.string())
        }
        assertTrue("Dns was called: $dnsCalls", dnsCalls.isEmpty())
    }

    @Test
    fun webSocketEchoThroughSocksNeverCallsDns() {
        assumeNotNull(port, secret, wsHost)
        val got = CountDownLatch(1)
        var echoed: String? = null
        var failure: Throwable? = null
        val ws = client().newWebSocket(
            Request.Builder().url("ws://$wsHost/").build(),
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    webSocket.send("ping-t1")
                }
                override fun onMessage(webSocket: WebSocket, text: String) {
                    echoed = text
                    got.countDown()
                }
                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    failure = t
                    got.countDown()
                }
            },
        )
        assertTrue("no echo within 120 s", got.await(120, TimeUnit.SECONDS))
        ws.close(1000, null)
        assertEquals("failure: $failure", "ping-t1", echoed)
        assertTrue("Dns was called: $dnsCalls", dnsCalls.isEmpty())
    }

    @Test
    fun targetsOutsideTheAllowListAreRefused() {
        assumeNotNull(port, secret, otherHost, httpHost)
        for (url in listOf("http://$otherHost/", "http://example.com/", "http://93.184.216.34/", "http://$httpHost:8080/")) {
            try {
                client().newCall(Request.Builder().url(url).build()).execute().close()
                fail("expected a refusal for $url")
            } catch (_: IOException) {
                // refused by the listener (SOCKS reply != success)
            }
        }
        assertTrue("Dns was called: $dnsCalls", dnsCalls.isEmpty())
    }
}
