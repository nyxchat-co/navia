// Interop driver for tests/interop on the generated Swift bindings (built for the host with swiftc,
// no simulator): one JSON request per line on stdin, one JSON response per line on stdout. The
// protocol is in tests/interop/README.md.
import Foundation

func bytes(_ req: [String: Any], _ key: String) -> Data? {
    guard let text = req[key] as? String else { return nil }
    return Data(base64Encoded: text)
}

func errorCode(_ error: Error) -> String {
    guard error is RatchetError else { return String(describing: error) }
    // "BadMac(message: ...)" -> "bad_mac"
    let name = String(String(describing: error).prefix { $0 != "(" })
    var code = ""
    for (i, ch) in name.enumerated() {
        if ch.isUppercase && i > 0 { code += "_" }
        code += ch.lowercased()
    }
    return code
}

var engine: RatchetEngine?
var account: Data?
var session: Data?

func handle(_ req: [String: Any]) throws -> [String: Any] {
    let op = req["op"] as! String
    if op == "new" {
        engine = try RatchetEngine(pickleKey: bytes(req, "key")!)
        return [:]
    }
    let engine = engine!
    switch op {
    case "account":
        account = try engine.newAccount()
        return ["ik": try engine.identityKey(account: account!).base64EncodedString()]
    case "bundle":
        let bundle = try engine.bundle(account: account!)
        account = bundle.account
        return [
            "ik": bundle.ik.base64EncodedString(), "otk": bundle.otk.base64EncodedString(),
            "kem": bundle.kem.base64EncodedString(), "caps": Int(bundle.caps),
        ]
    case "start":
        session = try engine.startOutbound(
            account: account!, peerIk: bytes(req, "ik")!, peerOtk: bytes(req, "otk")!,
            peerKem: bytes(req, "kem")!, peerCaps: UInt8(req["caps"] as! Int))
        return [:]
    case "encrypt":
        let sent = try engine.encrypt(session: session!, plaintext: Data((req["pt"] as! String).utf8))
        session = sent.session
        return ["ct": sent.ct.base64EncodedString(), "epoch": Int(try engine.sessionPqEpoch(session: session!))]
    case "decrypt":
        let plaintext: Data
        if let current = session {
            let got = try engine.decrypt(session: current, ct: bytes(req, "ct")!)
            session = got.session
            plaintext = got.plaintext
        } else {
            let got = try engine.acceptInbound(account: account!, pinnedPeerIk: bytes(req, "peer_ik"), ct: bytes(req, "ct")!)
            account = got.account
            session = got.session
            plaintext = got.plaintext
        }
        return ["pt": String(decoding: plaintext, as: UTF8.self), "epoch": Int(try engine.sessionPqEpoch(session: session!))]
    case "epoch":
        return ["epoch": Int(try engine.sessionPqEpoch(session: session!))]
    case "pickle":
        return [
            "session": session?.base64EncodedString() ?? NSNull(),
            "account": account?.base64EncodedString() ?? NSNull(),
        ]
    case "restore":
        session = bytes(req, "session")
        account = bytes(req, "account")
        return [:]
    default:
        throw NSError(domain: "interop", code: 1, userInfo: [NSLocalizedDescriptionKey: "unknown op \(op)"])
    }
}

while let line = readLine() {
    var res: [String: Any]
    do {
        let req = try JSONSerialization.jsonObject(with: Data(line.utf8)) as! [String: Any]
        res = try handle(req)
    } catch {
        res = ["error": errorCode(error)]
    }
    let data = try! JSONSerialization.data(withJSONObject: res)
    print(String(decoding: data, as: UTF8.self))
    fflush(stdout)
}
