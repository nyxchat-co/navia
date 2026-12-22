import Foundation
@preconcurrency import NaviaTor

/// What one trip through navia-tor produced without a network: the manager's
/// status before `start`, the stable code of the error a config with relative
/// directories got, the built-in Snowflake bridge lines, and a proof of work solved and checked.
public struct TorSmoke {
    public let status: TorStatus
    /// `invalid_config`: the code is the error's message, never Arti's own text.
    public let invalidConfigCode: String?
    public let snowflakeLines: [String]
    public let proof: UInt64
    public let proofChecks: Bool
    public let proofForOtherDidChecks: Bool
}

/// Calls the dynamic navia_torFFI framework the way an app does, through the
/// `NaviaTor` product: it loads the framework, runs a synchronous, an async and
/// a throwing export, and needs no network (the config is refused before Tor
/// touches the disk or the network).
public func torSmoke() async throws -> TorSmoke {
    let manager = TorManager()
    let status = manager.status()

    let config = TorConfig(
        stateDir: "relative/state",
        cacheDir: "relative/cache",
        onionHosts: [],
        bridgeLines: [],
        ptEndpoints: []
    )
    var invalidConfigCode: String?
    do {
        try await manager.start(config: config)
    } catch TorError.InvalidConfig(let message) {
        invalidConfigCode = message
    }

    let nonce = Data(repeating: 7, count: 16)
    let did = "did:peer:2.smoke"
    let proof = try await powSolve(nonce: nonce, did: did, bits: 12, cancel: PowCancel())

    return TorSmoke(
        status: status,
        invalidConfigCode: invalidConfigCode,
        snowflakeLines: builtinSnowflakeBridgeLines(),
        proof: proof,
        proofChecks: try powVerify(nonce: nonce, did: did, bits: 12, n: proof),
        proofForOtherDidChecks: try powVerify(nonce: nonce, did: "did:peer:2.other", bits: 12, n: proof)
    )
}
