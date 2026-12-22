import Foundation
import SPMSmoke
import Testing

// The file is the one navia-ratchet's, navia-core's and navia-wasm's tests replay. The test reads it
// from the repository by this file's path, which works on the simulator (it runs on the host's disk).
@Test("ratchet-v3.json vectors through navia_coreFFI.xcframework", .timeLimit(.minutes(1)))
func ratchetVectorsThroughTheBindings() throws {
    var root = URL(fileURLWithPath: #filePath)
    for _ in 0..<5 { root.deleteLastPathComponent() }
    let file = root.appendingPathComponent("rust/navia-ratchet/tests/vectors/ratchet-v3.json")

    let replay = try replayRatchetVectors(json: Data(contentsOf: file))

    #expect(replay.mismatches.isEmpty, "\(replay.mismatches)")
    #expect(replay.messages >= 6)
    #expect(replay.negatives >= 5)
}
