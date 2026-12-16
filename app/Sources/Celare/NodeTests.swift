import Foundation
import os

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
    static let sampleBytes = 1_000_000
    let node: String
    let success: Int
    let medianMbps: Double
    let samples: [Sample]
    var comparisonRun: Bool? = nil

    var lastTest: String {
        let title = comparisonRun == true ? "Last comparison" : "Last download"
        return "\(title) · \(summary)"
    }

    struct Sample: Decodable, Sendable {
        let error: String?
        var ok: Bool? = nil
        var bytes: Int? = nil
        var timedOut: Bool? = nil
        var status: Int? = nil
    }

    /// Only show structured progress from the fixed-size comparison.
    /// Never put raw transport errors or URLs into comparison help.
    var comparisonDetails: String {
        var lines = [String]()
        for (index, sample) in samples.enumerated() where sample.ok == false {
            let label = "Download \(index + 1)"
            if let bytes = sample.bytes, bytes > 0, bytes < Self.sampleBytes {
                let outcome = sample.timedOut == true ? "timed out" : "stopped"
                lines.append("\(label) \(outcome) after \(bytes.formatted()) of \(Self.sampleBytes.formatted()) bytes.")
            } else if sample.timedOut == true {
                if sample.status == 200 && (sample.bytes ?? 0) == 0 {
                    lines.append("\(label) timed out before the first file byte.")
                } else {
                    lines.append("\(label) timed out.")
                }
            } else {
                lines.append("\(label) failed.")
            }
        }
        if success > 0 { lines.append("Speed is the median of completed downloads.") }
        return lines.joined(separator: "\n")
    }

    var rate: String {
        guard success > 0 else { return "Failed" }
        return "\(medianMbps.formatted(.number.precision(.fractionLength(1)))) Mbps"
    }

    var summary: String {
        let count = "\(success)/\(samples.count)"
        guard success > 0 else { return "\(count) complete" }
        return "\(rate) · \(count)"
    }
}

extension CLI {
    func downloadTest(_ name: String) async throws -> DownloadResult {
        struct Results: Decodable, Sendable { let results: [DownloadResult] }
        let response: Results = try await run([
            "nodes", "bench", "--url", "https://speed.cloudflare.com/__down?bytes=\(DownloadResult.sampleBytes)",
            "--bytes", String(DownloadResult.sampleBytes), "--repeat", "3", "--", name,
        ])
        guard let result = response.results.first, result.node == name else {
            throw Failure(code: "empty", message: "No download result for \(name)", hint: nil)
        }
        return result
    }
}

/// A comparison belongs to one pair of saved profile revisions. The
/// current engine and any saved routing rules stay in place.
struct DownloadComparison: Sendable {
    let current: NodeView
    let candidate: NodeView
    var results: [DownloadResult]?

    var nodes: [NodeView] { [current, candidate] }
}

/// Cancel only the isolated bench process. A click may race the worker's
/// launch or arrive before Process.run returns on the background thread.
final class ComparisonRun: Sendable {
    private let state = OSAllocatedUnfairLock(initialState: (process: Process?.none, cancelled: false))

    func checkCancellation() throws {
        if state.withLock({ $0.cancelled }) { throw CancellationError() }
    }

    func started(_ process: Process) {
        let stop = state.withLock {
            $0.process = process
            return $0.cancelled
        }
        if stop && process.isRunning { process.terminate() }
    }

    func cancel() {
        let process = state.withLock {
            $0.cancelled = true
            return $0.process
        }
        if let process, process.isRunning { process.terminate() }
    }
}

extension CLI {
    func compareDownloads(_ pair: DownloadComparison, run: ComparisonRun) async throws -> [DownloadResult] {
        struct Results: Decodable, Sendable {
            let results: [DownloadResult]
            let reuseEngine: Bool
        }

        // One process alternates the first profile on successive rounds.
        // Each profile keeps its own isolated engine for all three requests.
        let names = pair.nodes.map(\.name)
        let arguments = [
            "nodes", "bench", "--url", "https://speed.cloudflare.com/__down?bytes=\(DownloadResult.sampleBytes)",
            "--bytes", String(DownloadResult.sampleBytes), "--repeat", "3", "--reuse-engine", "--require-active-first", "--",
        ] + names
        let response = try await withTaskCancellationHandler {
            try await Self.waitForCommand {
                try run.checkCancellation()
                let output = Result { try runSync(arguments, as: Results.self, started: run.started) }
                try run.checkCancellation()
                return try output.get()
            }
        } onCancel: {
            run.cancel()
        }
        try Task.checkCancellation()
        guard response.reuseEngine, response.results.map(\.node) == names,
              response.results.allSatisfy({ result in
                  result.samples.count == 3 && result.samples.allSatisfy { $0.ok != nil }
                      && result.samples.filter { $0.ok == true }.count == result.success
                      && result.medianMbps.isFinite
                      && (result.success == 0 ? result.medianMbps == 0 : result.medianMbps > 0)
              }) else {
            throw Failure(code: "invalid_comparison", message: "Unexpected download results", hint: nil)
        }
        return response.results.map { result in
            var result = result
            result.comparisonRun = true
            return result
        }
    }
}
