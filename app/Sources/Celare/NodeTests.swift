import Foundation

extension CLI {
    // All measurement requests share the same limit. Waiting for a child
    // process here leaves Swift's cooperative threads free for other commands.
    private static let probes: OperationQueue = {
        let queue = OperationQueue()
        queue.name = "sh.celare.probes"
        queue.maxConcurrentOperationCount = 6
        return queue
    }()

    func testNode(_ name: String) async -> TestResult {
        await withCheckedContinuation { continuation in
            Self.probes.addOperation {
                continuation.resume(returning: testNodeSync(name))
            }
        }
    }

    private func testNodeSync(_ name: String) -> TestResult {
        struct Tests: Decodable { let results: [TestResult] }
        do {
            let tests: Tests = try runSync(["nodes", "test", name])
            guard let result = tests.results.first else {
                throw Failure(code: "empty", message: "No test result for \(name)", hint: nil)
            }
            return result
        } catch let failure as Failure {
            return TestResult(node: name, ok: false, latencyMs: nil, error: failure.message)
        } catch {
            return TestResult(node: name, ok: false, latencyMs: nil, error: error.localizedDescription)
        }
    }
}
