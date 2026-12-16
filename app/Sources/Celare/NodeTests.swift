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

    func testNode(_ name: String, activeOnly: Bool = false) async -> TestResult? {
        await withCheckedContinuation { continuation in
            Self.probes.addOperation {
                continuation.resume(returning: testNodeSync(name, activeOnly: activeOnly))
            }
        }
    }

    private func testNodeSync(_ name: String, activeOnly: Bool) -> TestResult? {
        struct Tests: Decodable { let results: [TestResult] }
        do {
            let options = activeOnly ? ["--active-only"] : []
            let tests: Tests = try runSync(["nodes", "test"] + options + ["--", name])
            guard tests.results.count == 1, let result = tests.results.first, result.node == name else {
                throw Failure(code: "empty", message: "No test result for \(name)", hint: nil)
            }
            return result
        } catch {
            // A skipped automatic test or older CLI must leave prior measurements intact.
            if activeOnly { return nil }
            let message = (error as? Failure)?.message ?? error.localizedDescription
            return TestResult(node: name, ok: false, latencyMs: nil, error: message)
        }
    }
}

struct DownloadResult: Decodable, Sendable {
    let node: String
    let success: Int
    let medianMbps: Double
    let samples: [Sample]

    struct Sample: Decodable, Sendable {
        let error: String?
    }

    var summary: String {
        let count = "\(success)/\(samples.count)"
        guard success > 0 else { return "\(count) complete" }
        return "\(medianMbps.formatted(.number.precision(.fractionLength(1)))) Mbps · \(count)"
    }
}

extension CLI {
    func downloadTest(_ name: String) async throws -> DownloadResult {
        struct Results: Decodable, Sendable { let results: [DownloadResult] }
        let response: Results = try await run([
            "nodes", "bench", "--url", "https://speed.cloudflare.com/__down?bytes=1000000",
            "--bytes", "1000000", "--repeat", "3", "--", name,
        ])
        guard let result = response.results.first, result.node == name else {
            throw Failure(code: "empty", message: "No download result for \(name)", hint: nil)
        }
        return result
    }
}
