import Foundation
import Testing
@testable import Celare

@MainActor
struct NodeTestsTests {
    @Test func routeWarningsUseOnlyRecognizedCodes() throws {
        for (reason, label) in [("no_ipv4_route", "No IPv4"), ("no_ipv6_route", "No IPv6"),
                                ("no_default_route", "No route"), ("server unavailable", "Failed")] {
            let data = Data(#"{"node":"test","ok":false,"reason":"\#(reason)","error":"no_ipv4_route"}"#.utf8)
            let result = try JSONDecoder.celare.decode(TestResult.self, from: data)
            #expect(result.label == label)
        }
    }

    @Test func completedNodesAppearBeforeSlowNodesAndControlsStayAvailable() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let model = AppModel(cli: fixture.cli)
        model.nodes = [node("fast"), node("slow")]
        model.tunnel = Tunnel(state: "up", node: "fast", since: .now, pending: nil,
                              version: "test", lastNode: "fast", system: nil)
        let task = Task { await model.testNodes() }
        for _ in 0..<500 {
            if model.latency["fast"] != nil { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        let fast = try #require(model.latency["fast"])
        #expect(fast.ok)
        #expect(model.latency["slow"] == nil)
        #expect(model.testingNodes == ["slow"])
        #expect(model.busy == nil)

        // Retest a completed row while the other probe is still pending.
        model.latency["fast"] = nil
        await model.testNodes(["fast"])
        #expect(model.latency["fast"]?.ok == true)
        #expect(model.testingNodes == ["slow"])

        await model.disconnect()
        #expect(model.tunnel?.state == "down")
        #expect(model.testingNodes.contains("slow"))
        try Data().write(to: fixture.directory.appendingPathComponent("release"))
        await task.value
        #expect(model.testingNodes.isEmpty)
        #expect(model.latency["slow"]?.error == "probe released")
        #expect(model.notice == nil)
    }

    @Test func connectUsesFirstReplyWhileAnotherNodeIsStillPending() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let model = AppModel(cli: fixture.cli)
        model.nodes = [node("fast"), node("slow")]
        let task = Task { await model.connect() }
        for _ in 0..<500 {
            if model.chosen != nil && model.busy == nil { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(model.chosen == "fast")
        #expect(model.testingNodes == ["slow"])
        #expect(!model.waitingForNode)
        #expect(model.error == nil)
        try Data().write(to: fixture.directory.appendingPathComponent("release"))
        await task.value
        #expect(model.error == nil)
    }

    @Test func connectCanJoinAnExistingMeasurementAndBeCancelled() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let model = AppModel(cli: fixture.cli)
        model.nodes = [node("slow"), node("delayed")]
        let task = Task { await model.testNodes() }
        for _ in 0..<500 {
            if !model.testingNodes.isEmpty { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(model.testingNodes == ["slow", "delayed"])
        await model.connect()
        #expect(model.waitingForNode)
        #expect(model.error == nil)
        model.waitingForNode = false
        try Data().write(to: fixture.directory.appendingPathComponent("release"))
        await task.value
        #expect(model.latency["delayed"]?.ok == true)
        #expect(model.chosen == nil)
        #expect(model.error == nil)
    }

    @Test func automaticConnectProbesOnlyNodesUsingGlobalRules() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let model = AppModel(cli: fixture.cli)
        let full = NodeView(name: "fast", source: "config", protocol: "continuity", address: "192.0.2.1",
                            port: 8443, transport: nil, security: nil, fullTunnel: true)
        model.nodes = [full, node("delayed")]
        let task = Task { await model.connect() }
        for _ in 0..<500 {
            if model.testingNodes.contains("delayed") { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(model.latency["fast"] == nil && model.testingNodes == ["delayed"])
        #expect(model.waitingForNode && model.chosen == nil)
        try Data().write(to: fixture.directory.appendingPathComponent("release"))
        await task.value
        #expect(model.chosen == "delayed")
        #expect(!model.waitingForNode && model.error == nil)

        model.chosen = nil
        model.nodes = [full, node("broken")]
        await model.connect()
        #expect(model.chosen == nil && !model.waitingForNode)
        #expect(model.error?.code == "no_working_node")
        #expect(model.error?.hint?.contains("global rules") == true)
    }

    @Test func downloadTestKeepsLatencyAndSelectionSeparate() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let model = AppModel(cli: fixture.cli)
        let target = node("fast")
        model.nodes = [target]
        await model.testDownload(target)
        #expect(model.downloads[target]?.success == 2)
        #expect(model.downloads[target]?.summary.contains("2/3") == true)
        #expect(model.downloading == nil)
        #expect(model.latency.isEmpty)
        #expect(model.chosen == nil)
    }

    @Test func connectReportsFailureWhenEveryNodeFails() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let model = AppModel(cli: fixture.cli)
        model.nodes = [node("broken"), node("slow")]
        try Data().write(to: fixture.directory.appendingPathComponent("release"))
        await model.connect()
        #expect(!model.waitingForNode)
        #expect(model.error?.code == "no_working_node")
    }

    @Test func profilesAreLiteralArgumentsAndTimeoutIsDistinct() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let timeout = await fixture.cli.testNode("--timeout=0")
        #expect(timeout?.label == "Timed out")
        let bad = await fixture.cli.testNode("wrong")
        #expect(bad?.ok == false && bad?.node == "wrong" && bad?.label == "Failed")
        let fast = await fixture.cli.testNode("fast")
        #expect(fast?.label == "15 ms")
    }

    @Test func commandFailureIsShownOnItsNode() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let model = AppModel(cli: fixture.cli)
        model.nodes = [node("broken")]
        await model.testNodes()
        #expect(model.latency["broken"]?.ok == false)
        #expect(model.latency["broken"]?.error == "node unavailable")
        #expect(model.testingNodes.isEmpty)
        #expect(model.busy == nil)
    }

    @Test func openingTheMenuOnlyMeasuresTheActiveProfileWhenStale() async throws {
        let fixture = try Fixture()
        defer { fixture.remove() }
        let model = AppModel(cli: fixture.cli)
        model.nodes = [node("fast"), node("broken")]
        model.nodesLoaded = true
        model.tunnel = Tunnel(state: "down", node: nil, since: .now, pending: nil,
                              version: "test", lastNode: "fast", system: nil)

        await model.measureIfStale()
        #expect(model.latency.isEmpty)
        model.tunnel?.recovering = true
        await model.measureIfStale()
        #expect(model.latency.isEmpty)
        model.tunnel = Tunnel(state: "up", node: "fast", since: .now, pending: nil,
                              version: "test", lastNode: "fast", system: nil)
        await model.measureIfStale()
        #expect(model.latency["fast"]?.latencyMs == 15)
        #expect(model.latency["broken"] == nil)
        #expect(model.notice == nil)

        model.latency = [:]
        await model.measureIfStale(now: .now.addingTimeInterval(AppModel.staleAfter - 5))
        #expect(model.latency["fast"] == nil)

        await model.measureIfStale(now: .now.addingTimeInterval(AppModel.staleAfter + 5))
        #expect(model.latency["fast"]?.ok == true)
    }

    @Test func tryFromMenuPreservesTheChoiceUntilKeep() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            printf '%s\\n' "$@" >> calls
            case "$1" in
              connect) echo '{"data":{}}' ;;
              confirm) touch kept; echo '{"data":{}}' ;;
              status)
                if [ -f kept ]; then
                  echo '{"data":{"state":"up","node":"--url=x","since":"2026-12-10T20:00:00Z"}}'
                else
                  echo '{"data":{"state":"up","node":"--url=x","since":"2026-12-10T20:00:00Z","pending":{"action":"connect","state":"pending","id":"abc","from":{"node":"my home"},"to":{"node":"--url=x"}}}}'
                fi ;;
              *) exit 1 ;;
            esac
            """)
        let model = AppModel(cli: CLI(binary: f.directory.appendingPathComponent("celare")))
        let old = node("my home"), candidate = node("--url=x")
        var separate = node("separate")
        separate.fullTunnel = true
        model.nodes = [old, candidate, separate]
        model.nodesLoaded = true
        model.chosen = old.name
        #expect(!model.canTry(candidate))
        model.tunnel = Tunnel(state: "up", node: old.name, since: .now, pending: nil,
                              version: "test", lastNode: old.name, system: nil)
        #expect(!model.canTry(old))
        #expect(!model.canTry(separate))
        #expect(!model.canTry(node("removed")))
        model.appVersion = "newer"
        #expect(!model.canTry(candidate))
        model.appVersion = "test"
        #expect(model.canTry(candidate))
        await model.tryNode(candidate)
        #expect(model.error == nil)
        #expect(model.chosen == old.name)
        #expect(model.tunnel?.pending?.id == "abc")
        #expect(!model.canTry(old))
        await model.choose(separate.name)
        await model.tryNode(old)
        #expect(model.chosen == old.name)
        let sent = f.read("calls")?.split(separator: "\n").map(String.init)
        #expect(sent == ["connect", "--probe", "https://www.gstatic.com/generate_204",
                         "--try-from=my home", "--confirm", "60s", "--json", "--", "--url=x", "status", "--json"])
        await model.confirm("abc")
        #expect(model.error == nil)
        #expect(model.chosen == candidate.name)
        #expect(model.tunnel?.pending == nil)
    }

    @Test func trialGuardsRejectStaleOrOverlappingClicks() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            echo "$*" >> calls
            echo '{"data":{}}'
            """)
        let model = AppModel(cli: CLI(binary: f.directory.appendingPathComponent("celare")))
        model.nodes = [node("saved"), node("trial"), node("other")]
        model.chosen = "saved"
        model.busy = "Connecting…"
        await model.choose("other")
        #expect(model.chosen == "saved")
        let pending = Change(id: "current", action: "connect", state: "pending", from: Endpoint(node: "saved"),
                             to: Endpoint(node: "trial"), createdAt: .now, deadline: .now.addingTimeInterval(60), reason: nil)
        model.tunnel = Tunnel(state: "up", node: "trial", since: .now, pending: pending,
                              version: "test", lastNode: "saved", system: nil)
        await model.confirm("current")
        await model.revert("current")
        #expect(model.busy == "Connecting…")
        model.busy = nil
        await model.confirm("previous")
        await model.revert("previous")
        #expect(f.read("calls") == nil)
        #expect(model.error == nil)
    }

    @Test func slowStatusCannotUndoANewerPendingTrial() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            if [ ! -f started ]; then
              touch started
              n=0
              while [ ! -f release ] && [ "$n" -lt 500 ]; do sleep 0.01; n=$((n+1)); done
              echo '{"data":{"state":"up","node":"saved","since":"2026-12-10T20:00:00Z"}}'
            else
              echo '{"data":{"state":"up","node":"trial","since":"2026-12-10T20:00:00Z","pending":{"action":"connect","state":"pending","id":"current"}}}'
            fi
            """)
        let model = AppModel(cli: CLI(binary: f.directory.appendingPathComponent("celare")))
        let old = Task { await model.refreshTunnel() }
        for _ in 0..<500 {
            if f.read("started") != nil { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(f.read("started") != nil)
        await model.refreshTunnel()
        #expect(model.tunnel?.pending?.id == "current")
        try Data().write(to: f.directory.appendingPathComponent("release"))
        await old.value
        #expect(model.tunnel?.pending?.id == "current")
    }

    @Test func skippedActiveMeasurementPreservesPriorResult() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            echo "$*" >> calls
            case "$3" in
              --active-only) echo '{"ok":true,"data":{"results":[]}}' ;;
              --json) echo '{"ok":true,"data":{"results":[{"node":"--url=x","ok":true,"latencyMs":21}]}}' ;;
              *) exit 1 ;;
            esac
            """)
        let model = AppModel(cli: CLI(binary: f.directory.appendingPathComponent("celare")))
        model.nodes = [node("--url=x")]
        model.nodesLoaded = true
        model.tunnel = Tunnel(state: "up", node: "--url=x", since: .now, pending: nil,
                              version: "test", lastNode: nil, system: nil)
        await model.testNodes()
        let stale = Date.now.addingTimeInterval(AppModel.staleAfter + 5)
        await model.measureIfStale(now: stale)
        #expect(model.latency["--url=x"]?.latencyMs == 21 && model.testingNodes.isEmpty)
        #expect(model.error == nil && model.notice == nil)
        #expect(f.read("calls") == "nodes test --json -- --url=x\nnodes test --active-only --json -- --url=x\n")
    }

    @Test func importingASubscriptionDoesNotProbeItsServers() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            case "$1 $2" in
              'config init') echo '{"data":{"path":"config.toml"}}' ;;
              'subs add') echo '{"data":{}}' ;;
              'subs list') echo '{"data":[]}' ;;
              'nodes list') echo '{"data":[{"name":"new","protocol":"trojan","source":"config","address":"192.0.2.9","port":443}]}' ;;
              'nodes test') echo contacted >> probes; echo '{"data":{"results":[{"node":"new","ok":true,"latencyMs":19}]}}' ;;
              *) exit 1 ;;
            esac
            """)
        let model = AppModel(cli: CLI(binary: f.directory.appendingPathComponent("celare")))
        #expect(await model.add("https://example.test/feed"))
        #expect(model.nodes.map(\.name) == ["new"])
        await Task.yield()
        #expect(model.testingNodes.isEmpty && f.read("probes") == nil && model.latency.isEmpty)
        await model.testNodes()
        #expect(f.read("probes") == "contacted\n" && model.latency["new"]?.ok == true)
    }

    @Test func updatingAFlagLikeSubscriptionOnlyRefreshesThatSubscription() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            case "$1 $2" in
              'subs update') echo "$*" >> selected; echo '{"data":{}}' ;;
              *) echo '{"data":[]}' ;;
            esac
            """)
        let model = AppModel(cli: CLI(binary: f.directory.appendingPathComponent("celare")))
        await model.updateSubscriptions(["--json"])
        #expect(f.read("selected") == "subs update --json -- --json\n")
    }

    private func node(_ name: String) -> NodeView {
        NodeView(name: name, source: "config", protocol: "trojan", address: "127.0.0.1",
                 port: 443, transport: "tcp", security: "tls")
    }
}

private struct Fixture {
    let directory: URL
    let cli: CLI

    init() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let script = directory.appendingPathComponent("celare")
        cli = CLI(binary: script)
        // The slow node cannot finish until the test explicitly releases it.
        // A finite guard prevents a regression from leaving a child behind.
        let contents = #"""
        #!/bin/sh
        case "$1" in
          connect|disconnect) echo '{"ok":true,"data":{}}'; exit 0 ;;
          status) echo '{"ok":true,"data":{"state":"down","since":"2026-10-21T00:00:00Z"}}'; exit 0 ;;
        esac
        if [ "$2" = bench ]; then
            echo '{"ok":true,"data":{"results":[{"node":"fast","success":2,"medianMbps":20,"samples":[{},{"error":"timeout"},{}]}]}}'
            exit 0
        fi
        if [ "$3" = --active-only ]; then shift; fi
        [ "$3" = --json ] && [ "$4" = -- ] && [ "$#" -eq 5 ] || exit 9
        case "$5" in
          --timeout=0) echo '{"ok":true,"data":{"results":[{"node":"--timeout=0","ok":false,"timedOut":true,"error":"test timeout"}]}}' ;;
          wrong) echo '{"ok":true,"data":{"results":[{"node":"other","ok":true,"latencyMs":123}]}}' ;;
          fast) echo '{"ok":true,"data":{"results":[{"node":"fast","ok":true,"latencyMs":15}]}}' ;;
          broken) echo '{"ok":false,"error":{"code":"test_failed","message":"node unavailable"}}'; exit 1 ;;
          slow|delayed)
            dir=$(/usr/bin/dirname "$0")
            count=0
            while [ ! -f "$dir/release" ]; do
              count=$((count+1))
              [ "$count" -gt 1000 ] && exit 1
              /bin/sleep 0.01
            done
            if [ "$5" = delayed ]; then
              echo '{"ok":true,"data":{"results":[{"node":"delayed","ok":true,"latencyMs":50}]}}'
            else
              echo '{"ok":true,"data":{"results":[{"node":"slow","ok":false,"error":"probe released"}]}}'
            fi
            ;;
        esac
        """#
        try contents.write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
    }

    func remove() { try? FileManager.default.removeItem(at: directory) }
}
