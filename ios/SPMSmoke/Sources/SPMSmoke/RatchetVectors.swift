import CryptoKit
import Foundation
@preconcurrency import Navia

/// What one replay of the navia-ratchet known-answer file produced.
public struct RatchetReplay {
    /// Messages of the file that decrypted to their plaintext.
    public let messages: Int
    /// Negative cases that failed with their expected code.
    public let negatives: Int
    /// Everything that did not match, one line each; empty when the bindings agree with the file.
    public let mismatches: [String]
}

private struct Vectors: Decodable {
    struct Step: Decodable {
        let from: String
        let kind: String
        let plaintext: String
        let ct: String
        let state: String
        let epoch: UInt32
    }

    struct Negative: Decodable {
        let name: String
        let op: String
        let state: String
        let ct: String
        let pinnedIk: String?
        let pickleKey: String?
        let expect: String
    }

    let version: Int
    let pickleKey: String
    let aliceAccount: String
    let aliceIk: String
    let aliceSession: String
    let bobAccount: String
    let bobIk: String
    let bobOtk: String
    let bobKem: String
    let bobCaps: UInt8
    let kh: String
    let sessionId: String
    let messages: [Step]
    let negative: [Negative]
}

private struct NotBase64: Error {}

private func bytes(_ text: String) throws -> Data {
    guard let data = Data(base64Encoded: text) else { throw NotBase64() }
    return data
}

/// The stable code of a ratchet error: the message of every variant is its code. The switch has
/// no default, so a variant added to `RatchetError` stops this from compiling.
func ratchetCode(_ error: RatchetError) -> String {
    switch error {
    case .Duplicate(let code), .Gap(let code), .BadMac(let code), .MissingOneTimeKey(let code),
         .MismatchedIdentityKey(let code), .NonContributoryKey(let code), .Malformed(let code),
         .BadPickle(let code), .Internal(let code), .InvalidArgument(let code):
        return code
    }
}

/// Replays `ratchet-v3.json` (the file `navia-ratchet`'s own tests replay) through `RatchetEngine`
/// as Swift calls it: every message decrypts to its plaintext, in delivery order, each from the
/// receiver's state blob the file records, with the post-quantum epoch the file records, and every
/// negative case fails with its code.
public func replayRatchetVectors(json: Data) throws -> RatchetReplay {
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    let v = try decoder.decode(Vectors.self, from: json)

    var mismatches: [String] = []
    if v.version != 3 { mismatches.append("version \(v.version)") }

    let engine = try RatchetEngine(pickleKey: bytes(v.pickleKey))
    let aliceIk = try bytes(v.aliceIk)
    if try engine.identityKey(account: bytes(v.aliceAccount)) != aliceIk { mismatches.append("alice ik") }
    if try engine.identityKey(account: bytes(v.bobAccount)) != bytes(v.bobIk) { mismatches.append("bob ik") }
    if try engine.sessionId(session: bytes(v.aliceSession)) != v.sessionId { mismatches.append("alice session id") }

    // kh is the platform's own SHA-256 of the bundle's KEM key, and the file's bundle starts a
    // session Bob accepts.
    let kem = try bytes(v.bobKem)
    if kem.count != 1184 { mismatches.append("bob kem length") }
    if Data(SHA256.hash(data: kem)).base64EncodedString() != v.kh { mismatches.append("kh") }
    if try ratchetKemHash(kem: kem) != bytes(v.kh) { mismatches.append("ratchet_kem_hash") }
    let fresh = try engine.startOutbound(
        account: bytes(v.aliceAccount), peerIk: bytes(v.bobIk), peerOtk: bytes(v.bobOtk), peerKem: kem, peerCaps: v.bobCaps)
    let sent = try engine.encrypt(session: fresh, plaintext: Data("fresh".utf8))
    let accepted = try engine.acceptInbound(account: bytes(v.bobAccount), pinnedPeerIk: aliceIk, ct: sent.ct)
    if accepted.plaintext != Data("fresh".utf8) { mismatches.append("fresh handshake") }

    var messages = 0
    for (n, step) in v.messages.enumerated() {
        let ct = try bytes(step.ct)
        let preKey = step.kind == "pre_key"
        if ratchetIsPreKey(ct: ct) != preKey { mismatches.append("message \(n): is_pre_key") }
        if try ratchetMessageKind(ct: ct) != (preKey ? .preKey : .normal) { mismatches.append("message \(n): kind") }
        if preKey, try ratchetPreKeySessionId(ct: ct) != v.sessionId { mismatches.append("message \(n): pre-key session id") }

        let session: Data
        let plaintext: Data
        if n == 0 {
            // Bob's account and the first pre-key message, with Alice's identity key pinned.
            let inbound = try engine.acceptInbound(account: bytes(step.state), pinnedPeerIk: aliceIk, ct: ct)
            if inbound.peerIk != aliceIk { mismatches.append("message 0: peer ik") }
            session = inbound.session
            plaintext = inbound.plaintext
        } else {
            let decrypted = try engine.decrypt(session: bytes(step.state), ct: ct)
            session = decrypted.session
            plaintext = decrypted.plaintext
        }
        if try engine.sessionId(session: session) != v.sessionId { mismatches.append("message \(n): session id") }
        if try engine.sessionPqEpoch(session: session) != step.epoch { mismatches.append("message \(n): epoch") }
        if try plaintext != bytes(step.plaintext) { mismatches.append("message \(n): plaintext") }
        else { messages += 1 }
    }

    var negatives = 0
    for item in v.negative {
        let negativeEngine = try RatchetEngine(pickleKey: bytes(item.pickleKey ?? v.pickleKey))
        let state = try bytes(item.state)
        let ct = try bytes(item.ct)
        do {
            switch item.op {
            case "accept_inbound":
                _ = try negativeEngine.acceptInbound(account: state, pinnedPeerIk: item.pinnedIk.map(bytes), ct: ct)
            case "decrypt":
                _ = try negativeEngine.decrypt(session: state, ct: ct)
            default:
                mismatches.append("\(item.name): unknown op \(item.op)")
                continue
            }
            mismatches.append("\(item.name): no error")
        } catch let error as RatchetError {
            if ratchetCode(error) == item.expect { negatives += 1 }
            else { mismatches.append("\(item.name): \(ratchetCode(error)), expected \(item.expect)") }
        }
    }

    return RatchetReplay(messages: messages, negatives: negatives, mismatches: mismatches)
}
