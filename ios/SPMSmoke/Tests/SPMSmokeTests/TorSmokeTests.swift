import Foundation
import SPMSmoke
import Testing

// The time limit turns a hung FFI call into a failure instead of a CI job that
// runs until its timeout.
@Test("status, a refused start, bridge lines and a proof of work through navia_torFFI.xcframework", .timeLimit(.minutes(1)))
func statusStartBridgesAndProofOfWork() async throws {
    let smoke = try await torSmoke()

    #expect(smoke.status == .off)
    #expect(smoke.invalidConfigCode == "invalid_config")
    #expect(!smoke.snowflakeLines.isEmpty)
    #expect(smoke.snowflakeLines.allSatisfy { $0.hasPrefix("Bridge snowflake ") })
    // The smallest counter for nonce 16 x 0x07, DID "did:peer:2.smoke" and 12 bits, found with an
    // independent SHA-256 implementation (rust-tor/tests/vectors/pow-v1.json has the layout).
    #expect(smoke.proof == 1140)
    #expect(smoke.proofChecks)
    // The proof is bound to the DID: this fixed counter does not check for another.
    #expect(!smoke.proofForOtherDidChecks)
}
