import Foundation
import Testing
@testable import Celare

@MainActor
struct DownloadComparisonTests {
    private let home = NodeView(name: "my home", source: "config", protocol: "trojan",
                                address: "192.0.2.1", port: 443, transport: "tcp", security: "tls")
    private let other = NodeView(name: "--timeout=0", source: "config", protocol: "continuity",
                                 address: "192.0.2.2", port: 8443, transport: nil, security: "tls")

    private var output: String {
        #"""
        {"data":{"reuseEngine":true,"results":[
          {"node":"my home","success":3,"medianMbps":15,"samples":[{"ok":true},{"ok":true},{"ok":true}]},
          {"node":"--timeout=0","success":2,"medianMbps":24,"samples":[{"ok":true},{"ok":false,"error":"timeout"},{"ok":true}]}
        ]}}
        """#
    }

    private func model(_ f: ContinuitySetupTests.Fixture) -> AppModel {
        let model = AppModel(cli: CLI(binary: f.directory.appendingPathComponent("celare")))
        model.tunnel = Tunnel(state: "up", node: home.name, since: .now, pending: nil,
                              version: nil, lastNode: home.name, system: nil)
        model.nodes = [home, other]
        model.nodesLoaded = true
        model.chosen = home.name
        return model
    }

    @Test func comparesInOneProcessAndKeepsTheActiveProfile() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            printf '%s\\n' "$@" >> calls
            cat <<'END'
            \(output)
            END
            """)
        let m = model(f)
        let original = m.tunnel
        m.latency[home.name] = TestResult(node: home.name, ok: true, latencyMs: 99, error: nil)
        await m.compareDownloads(with: other)
        #expect(m.tunnel == original)
        #expect(m.chosen == home.name && m.connectTarget == home.name)
        #expect(m.latency[home.name]?.latencyMs == 99 && m.latency[other.name] == nil)
        #expect(m.comparison?.results?.map(\.success) == [3, 2])
        #expect(m.downloads[home]?.medianMbps == 15)
        #expect(m.downloads[other]?.summary.contains("2/3") == true)
        #expect(m.downloading == nil && m.error == nil)
        let args = f.read("calls")?.split(separator: "\n").map(String.init)
        #expect(args == ["nodes", "bench", "--url", "https://speed.cloudflare.com/__down?bytes=1000000",
                         "--bytes", "1000000", "--repeat", "3", "--reuse-engine", "--require-active-first", "--json", "--",
                         home.name, other.name])
        m.comparison = nil
        #expect(m.downloads[other]?.success == 2)
        #expect(m.downloads[other]?.lastTest.contains("Last comparison") == true)
        #expect(!m.pauseProfileSelection)
    }

    @Test func staleOrOverlappingActionsDoNotStartTraffic() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", "touch unexpected; exit 1")
        let m = model(f)
        await m.compareDownloads(with: home)
        m.testingNodes.insert(home.name)
        await m.compareDownloads(with: other)
        m.testingNodes.removeAll()
        m.downloading = home.name
        await m.compareDownloads(with: other)
        m.downloading = nil
        m.prepareTrial(other)
        #expect(m.trialCandidate == other)
        #expect(m.pauseProfileSelection)
        await m.choose(other.name)
        await m.connect(other.name)
        await m.compareDownloads(with: other)
        #expect(m.chosen == home.name && f.read("unexpected") == nil)
        m.tunnel = Tunnel(state: "up", node: home.name, since: .now.addingTimeInterval(10), pending: nil,
                          version: nil, lastNode: home.name, system: nil)
        #expect(m.trialCandidate == nil)
        await m.startTrial(other)
        m.nodes = [home]
        await m.compareDownloads(with: other)
        m.nodes.append(other)
        m.tunnel = nil
        await m.compareDownloads(with: other)
        #expect(f.read("unexpected") == nil)
        #expect(m.comparison == nil && m.error == nil)
    }

    @Test func rejectsIncompleteOrMismatchedDownloads() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        for response in [
            output.replacingOccurrences(of: "my home", with: "wrong"),
            output.replacingOccurrences(of: "\"reuseEngine\":true", with: "\"reuseEngine\":false"),
            output.replacingOccurrences(of: "\"success\":2", with: "\"success\":3"),
            output.replacingOccurrences(of: "\"medianMbps\":15", with: "\"medianMbps\":-1"),
        ] {
            try f.script("celare", "cat <<'END'\n\(response)\nEND")
            let m = model(f)
            await m.compareDownloads(with: other)
            #expect(m.downloads.isEmpty && m.comparison == nil && m.downloading == nil)
            #expect(m.error?.code == "invalid_comparison")
            #expect(m.chosen == home.name)
        }
        let allFailed = DownloadResult(node: other.name, success: 0, medianMbps: 0,
                                       samples: Array(repeating: .init(error: "timeout", ok: false), count: 3))
        #expect(allFailed.rate == "Failed" && allFailed.summary == "0/3 complete")
    }

    @Test func rejectsStaleSessionAndClearsOldComparisonErrors() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        let m = model(f)
        let since = Date()
        func state(_ device: String, _ tun: String = "utun7") -> Tunnel {
            .init(state: "up", node: home.name, since: since, pending: nil, version: "mac", lastNode: home.name,
                  system: SystemInfo(interface: device, tun: tun))
        }
        m.tunnel = state("en0")
        m.appVersion = "old"
        #expect(m.comparisonPair(for: other) == nil)
        m.appVersion = "mac"
        try f.script("celare", "echo bad")
        await m.compareDownloads(with: other)
        #expect(m.error != nil)
        try f.script("celare", "cat <<'END'\n\(output)\nEND")
        await m.compareDownloads(with: other)
        #expect(m.error == nil && m.comparison?.results?.count == 2)
        m.tunnel = state("en0")
        #expect(m.comparison != nil)
        m.tunnel = state("en5")
        #expect(m.comparison == nil)
        m.comparison = m.comparisonPair(for: other)
        m.tunnel = state("en5", "utun8")
        #expect(m.comparison == nil)
    }

    @Test func comparisonHelpDistinguishesPartialReadsFromSilence() throws {
        let data = Data(#"""
        {"node":"Test","success":0,"medianMbps":0,"samples":[
          {"ok":false,"status":200,"timedOut":true,"bytes":234567,"error":"private.example"},
          {"ok":false,"status":200,"timedOut":true},
          {"ok":false,"status":200,"bytes":4444}
        ]}
        """#.utf8)
        let result = try JSONDecoder().decode(DownloadResult.self, from: data)
        let lines = result.comparisonDetails.components(separatedBy: "\n")
        try #require(lines.count == 3)
        #expect(lines[0] == "Download 1 timed out after \(234567.formatted()) of \(1_000_000.formatted()) bytes.")
        #expect(lines[1].contains("before the first file byte"))
        #expect(lines[2].contains("stopped after \(4444.formatted())"))
        #expect(!result.comparisonDetails.contains("private.example"))
        #expect(!result.comparisonDetails.contains("median"))
        #expect(result.summary == "0/3 complete")
    }

    @Test func cancellingBeforeLaunchSkipsTheComparison() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", "echo ran > calls")
        let cli = CLI(binary: f.directory.appendingPathComponent("celare"))
        let run = ComparisonRun()
        run.cancel()
        let pair = DownloadComparison(current: home, candidate: other)
        await #expect(throws: CancellationError.self) {
            try await cli.compareDownloads(pair, run: run)
        }
        #expect(f.read("calls") == nil)
    }

    enum Cancellation: CaseIterable { case dismissed, sessionChanged, taskCancelled }

    @Test(arguments: Cancellation.allCases)
    func cancellationStopsOnlyTheIsolatedTest(_ reason: Cancellation) async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            printf '%s\\n' "$1" >> calls
            trap ': > stopped; exit 1' TERM
            : > started
            n=0
            while [ "$n" -lt 40 ]; do sleep 0.1; n=$((n+1)); done
            """)
        let m = model(f)
        let run = Task { await m.compareDownloads(with: other) }
        for _ in 0..<200 where f.read("started") == nil {
            try await Task.sleep(for: .milliseconds(10))
        }
        // A delayed test task must never run a second command after its
        // original fixture expired. The isolation checks require a live job.
        try #require(f.read("started") != nil)
        try #require(m.comparison != nil && m.downloading == other.name)
        try #require(m.pauseProfileSelection)
        await m.choose(other.name)
        await m.connect(other.name)
        await m.compareDownloads(with: other)
        await m.measureIfStale()
        switch reason {
        case .dismissed: m.comparison = nil
        case .sessionChanged: m.tunnel = nil
        case .taskCancelled: run.cancel()
        }
        await run.value
        #expect(f.read("stopped") != nil)
        #expect(f.read("calls") == "nodes\n")
        #expect(m.downloading == nil && m.comparison == nil && m.downloads.isEmpty && m.error == nil)
        #expect(m.chosen == home.name)
    }
}
