import Foundation
import Testing
@testable import Celare

@MainActor
struct MenuLogicTests {
    @Test func continuityLinkAndDisplayName() {
        let link = "continuity://laptop@192.0.2.1:443?udp=1&alt=%5B2001:db8::1%5D:443#Home"
        #expect(Links.find(in: link) == [link])
        #expect(Names.protocol("continuity") == "Continuity")
    }

    @Test func localSOCKSLinkAndDisplayName() {
        let link = "localsocks://127.0.0.1:19080?pcs=" + String(repeating: "12", count: 32)
        #expect(Links.find(in: link) == [link])
        #expect(Names.protocol("localsocks") == "Local SOCKS5")
    }

    @Test func masqueLinkAndDisplayName() {
        let link = "masque://user:pass@[2001:db8::1]:443?alpn=h2#Home"
        #expect(Links.find(in: link) == [link])
        #expect(Names.protocol("masque") == "MASQUE")
        #expect(Names.transport("masque") == nil)
    }

    @Test func pastedTextYieldsOnlySubscriptionURLsAndShareLinks() {
        let pasted = """
        Your nodes:
        vless://uuid@203.0.113.1:443?security=reality#Tokyo
        trojan://pw@203.0.113.3:8444#home  vless://uuid@203.0.113.1:443?security=reality#Tokyo
        ftp://example.com/file  see https://panel.example.com/sub/abc
        ss://
        """
        #expect(Links.find(in: pasted) == [
            "vless://uuid@203.0.113.1:443?security=reality#Tokyo",
            "trojan://pw@203.0.113.3:8444#home",
            "https://panel.example.com/sub/abc",
        ])
    }

    @Test func connectPrefersThePickedNodeThenTheLastThenTheFastestMeasured() {
        let model = AppModel(cli: CLI(binary: URL(fileURLWithPath: "/nonexistent")))
        model.nodes = [node("a"), node("b"), node("c")]
        model.tunnel = tunnel(last: nil)
        #expect(model.connectTarget == nil)

        model.latency = [
            "a": TestResult(node: "a", ok: true, latencyMs: 300, error: nil),
            "b": TestResult(node: "b", ok: false, latencyMs: nil, error: "timeout"),
            "c": TestResult(node: "c", ok: true, latencyMs: 90, error: nil),
        ]
        #expect(model.connectTarget == "c")

        model.tunnel = tunnel(last: "a")
        #expect(model.connectTarget == "a")

        model.tunnel = tunnel(last: "gone")
        #expect(model.connectTarget == "c")

        model.tunnel = tunnel(last: "a")
        model.chosen = "b"
        #expect(model.connectTarget == "b")

        model.chosen = "removed"
        #expect(model.connectTarget == "a")
    }

    @Test func pickingANodeWhileDisconnectedDoesNotConnect() async {
        let model = AppModel(cli: CLI(binary: URL(fileURLWithPath: "/nonexistent")))
        model.nodes = [node("a"), node("b")]
        model.tunnel = tunnel(last: "a")
        await model.choose("b")
        #expect(model.connectTarget == "b")
        #expect(model.busy == nil && model.error == nil)
    }

    @Test func fullTunnelIsOptInAndNeverWinsAutomaticSelection() throws {
        let json = #"""
        [
          {"name":"VPS","source":"config","protocol":"continuity","address":"192.0.2.1","port":8443,"fullTunnel":true},
          {"name":"Home","source":"config","protocol":"continuity","address":"192.0.2.2","port":8443,"fullTunnel":false},
          {"name":"Old","source":"config","protocol":"continuity","address":"192.0.2.3","port":8443}
        ]
        """#
        let model = AppModel(cli: CLI(binary: URL(fileURLWithPath: "/nonexistent")))
        model.nodes = try JSONDecoder.celare.decode([NodeView].self, from: Data(json.utf8))
        #expect(model.nodes.map(\.fullTunnel) == [true, false, nil])
        #expect(!model.needsNodeChoice)
        model.latency["VPS"] = TestResult(node: "VPS", ok: true, latencyMs: 1, error: nil)
        #expect(model.connectTarget == nil)
        model.latency["Home"] = model.latency["VPS"]
        #expect(model.connectTarget == nil)
        model.latency["Old"] = TestResult(node: "Old", ok: true, latencyMs: 50, error: nil)
        #expect(model.connectTarget == "Old")
        model.latency["Home"] = TestResult(node: "Home", ok: true, latencyMs: 20, error: nil)
        #expect(model.connectTarget == "Home")
        model.tunnel = tunnel(last: "VPS")
        #expect(model.connectTarget == "VPS")
    }

    @Test func onlyFullTunnelNeedsAnExplicitChoiceBeforeFirstConnect() async {
        let model = AppModel(cli: CLI(binary: URL(fileURLWithPath: "/nonexistent")))
        model.nodes = [NodeView(name: "VPS", source: "config", protocol: "continuity", address: "192.0.2.1",
                                port: 8443, transport: nil, security: nil, fullTunnel: true)]
        model.tunnel = tunnel(last: nil)
        #expect(model.connectTarget == nil)
        #expect(model.needsNodeChoice)
        await model.connect()
        #expect(!model.waitingForNode && model.chosen == nil && model.error == nil)
        await model.choose("VPS")
        #expect(model.connectTarget == "VPS")
        #expect(!model.needsNodeChoice && model.error == nil)
    }

    @Test func linkNodesComeFirstAndSpeedSortPutsSilentNodesLast() {
        let model = AppModel(cli: CLI(binary: URL(fileURLWithPath: "/nonexistent")))
        model.nodes = [node("main/slow", sub: "main"), node("home"), node("main/dead", sub: "main"),
                       node("main/untested", sub: "main"), node("main/fast", sub: "main")]
        model.latency = [
            "main/slow": TestResult(node: "main/slow", ok: true, latencyMs: 400, error: nil),
            "main/dead": TestResult(node: "main/dead", ok: false, latencyMs: nil, error: "timeout"),
            "main/fast": TestResult(node: "main/fast", ok: true, latencyMs: 80, error: nil),
        ]
        let inOrder = model.groups()
        #expect(inOrder.map(\.subscription) == [nil, "main"])
        #expect(inOrder[1].nodes.map(\.shortName) == ["slow", "dead", "untested", "fast"])

        model.sortBySpeed = true
        #expect(model.groups()[1].nodes.map(\.shortName) == ["fast", "slow", "untested", "dead"])
        #expect(model.groups(matching: "FA").flatMap(\.nodes).map(\.name) == ["main/fast"])
    }

    @Test func usageLineWarnsNearTheQuotaAndAfterExpiry() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let roomy = Usage(uploadBytes: 1_000_000_000, downloadBytes: 4_000_000_000, totalBytes: 50_000_000_000,
                          expire: Int64(now.timeIntervalSince1970) + 10 * 86400)
        #expect(GroupHeader.usage(roomy, now: now) == "5 GB of 50 GB · 10 days left")
        #expect(!GroupHeader.runningOut(roomy, now: now))

        let full = Usage(uploadBytes: 0, downloadBytes: 46_000_000_000, totalBytes: 50_000_000_000, expire: 0)
        #expect(GroupHeader.runningOut(full, now: now))

        let lapsed = Usage(uploadBytes: 0, downloadBytes: 2_000_000_000, totalBytes: 0, expire: Int64(now.timeIntervalSince1970) - 60)
        #expect(GroupHeader.usage(lapsed, now: now) == "2 GB used · expired")
        #expect(GroupHeader.runningOut(lapsed, now: now))
    }

    private func node(_ name: String, sub: String? = nil) -> NodeView {
        NodeView(name: name, source: sub.map { "subscription:\($0)" } ?? "config", protocol: "vless",
                 address: "203.0.113.1", port: 443, transport: "tcp", security: "reality")
    }

    private func tunnel(last: String?) -> Tunnel {
        Tunnel(state: "down", node: nil, since: .now, pending: nil, version: nil, lastNode: last, system: nil)
    }
}
