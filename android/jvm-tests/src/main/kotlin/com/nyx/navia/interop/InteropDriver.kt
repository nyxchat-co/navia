package com.nyx.navia.interop

import java.util.Base64
import org.json.JSONObject
import uniffi.navia_core.RatchetEngine
import uniffi.navia_core.RatchetException

// Interop driver for tests/interop on the generated Kotlin bindings: one JSON request per line on
// stdin, one JSON response per line on stdout. The protocol is in tests/interop/README.md.

private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

private fun unb64(text: String): ByteArray = Base64.getDecoder().decode(text)

private fun JSONObject.bytes(key: String): ByteArray = unb64(getString(key))

private fun JSONObject.bytesOrNull(key: String): ByteArray? = if (isNull(key) || !has(key)) null else bytes(key)

private class Driver {
    var engine: RatchetEngine? = null
    var account: ByteArray? = null
    var session: ByteArray? = null

    fun handle(req: JSONObject): JSONObject {
        val res = JSONObject()
        val op = req.getString("op")
        if (op == "new") {
            engine = RatchetEngine(req.bytes("key"))
            return res
        }
        val engine = engine!!
        when (op) {
            "account" -> {
                account = engine.newAccount()
                res.put("ik", b64(engine.identityKey(account!!)))
            }
            "bundle" -> {
                val bundle = engine.bundle(account!!)
                account = bundle.account
                res.put("ik", b64(bundle.ik)).put("otk", b64(bundle.otk)).put("kem", b64(bundle.kem))
                    .put("caps", bundle.caps.toInt())
            }
            "start" -> session = engine.startOutbound(
                account!!, req.bytes("ik"), req.bytes("otk"), req.bytes("kem"), req.getInt("caps").toUByte(),
            )
            "encrypt" -> {
                val sent = engine.encrypt(session!!, req.getString("pt").toByteArray())
                session = sent.session
                res.put("ct", b64(sent.ct)).put("epoch", engine.sessionPqEpoch(session!!).toLong())
            }
            "decrypt" -> {
                val plaintext: ByteArray
                val current = session
                if (current != null) {
                    val got = engine.decrypt(current, req.bytes("ct"))
                    session = got.session
                    plaintext = got.plaintext
                } else {
                    val got = engine.acceptInbound(account!!, req.bytesOrNull("peer_ik"), req.bytes("ct"))
                    account = got.account
                    session = got.session
                    plaintext = got.plaintext
                }
                res.put("pt", String(plaintext)).put("epoch", engine.sessionPqEpoch(session!!).toLong())
            }
            "epoch" -> res.put("epoch", engine.sessionPqEpoch(session!!).toLong())
            "pickle" -> res.put("session", session?.let(::b64) ?: JSONObject.NULL)
                .put("account", account?.let(::b64) ?: JSONObject.NULL)
            "restore" -> {
                session = req.bytesOrNull("session")
                account = req.bytesOrNull("account")
            }
            else -> error("unknown op $op")
        }
        return res
    }
}

fun main() {
    val driver = Driver()
    while (true) {
        val line = readLine() ?: break
        val res = try {
            driver.handle(JSONObject(line))
        } catch (e: RatchetException) {
            JSONObject().put("error", e.message)
        } catch (e: Exception) {
            JSONObject().put("error", e.toString())
        }
        println(res.toString())
        System.out.flush()
    }
}
