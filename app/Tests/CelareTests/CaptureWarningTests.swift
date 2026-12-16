import Foundation
import Testing
@testable import Celare

@MainActor
struct CaptureWarningTests {
    private func status(_ issue: String, state: String = "up", recovering: Bool = false) throws -> Tunnel {
        let json = """
        {"node":"home","state":"\(state)","since":0,"recovering":\(recovering),"system":{"captureWarning":\(issue)}}
        """
        return try JSONDecoder().decode(Tunnel.self, from: Data(json.utf8))
    }

    @Test func warningKeepsDisconnectAndSuppressesConnectedState() throws {
        let model = AppModel(cli: CLI(binary: URL(fileURLWithPath: "/nonexistent")))
        model.nodesLoaded = true
        for (issue, label) in [
            ("tun_down", "VPN interface down"), ("tun_missing", "VPN interface missing"),
            ("routes_missing", "VPN routes missing"), ("dns_changed", "VPN DNS changed")
        ] {
            let t = try status("\"\(issue)\"")
            model.apply(tunnel: .success(t))
            #expect(t.hasSession && !t.isUp && !t.isRecovering)
            #expect(t.captureWarning == label)
            #expect(model.phase == .ready)
            #expect(model.tunnel?.node == "home")
        }
    }

    @Test func noAutomaticProbeAndDisconnectStillWorks() async throws {
        let fixture = try ContinuitySetupTests.Fixture()
        defer { fixture.clean() }
        try fixture.script("celare", """
            echo "$1" >> calls
            case "$1" in
                disconnect) echo '{"ok":true,"data":{}}' ;;
                status) echo '{"ok":true,"data":{"state":"down","since":"2026-10-21T00:00:00Z"}}' ;;
                *) exit 1 ;;
            esac
            """)
        let model = AppModel(cli: CLI(binary: fixture.directory.appendingPathComponent("celare")))
        model.nodesLoaded = true
        model.nodes = [NodeView(name: "home", source: "config", protocol: "continuity",
                                address: "192.0.2.10", port: 8443, transport: nil, security: nil)]
        model.tunnel = try status(#""routes_missing""#)
        await model.measureIfStale()
        #expect(fixture.read("calls") == nil)
        await model.disconnect()
        #expect(fixture.read("calls") == "disconnect\nstatus\n")
        #expect(model.tunnel?.state == "down" && model.tunnel?.captureWarning == nil)
        #expect(model.error == nil)
    }

    @Test func handoffWarningsKeepDisconnectAndPreferCaptureProblems() throws {
        func read(_ issue: String, capture: String = "", recovering: Bool = false) throws -> Tunnel {
            let json = """
            {"node":"private","state":"up","since":0,"recovering":\(recovering),
             "system":{"interface":"en7","captureWarning":"\(capture)","uplinkWarning":\(issue)}}
            """
            return try JSONDecoder().decode(Tunnel.self, from: Data(json.utf8))
        }
        for (issue, label) in [
            ("uplink_uncertain", "Reconnect needed"), ("uplink_rejected", "Network change failed"),
            ("uplink_unavailable", "Waiting for network")
        ] {
            let code = "\"\(issue)\""
            let t = try read(code)
            #expect(t.hasSession && !t.isUp && !t.isRecovering)
            #expect(t.warning == label && t.captureWarning == nil)
            let hint = try #require(t.uplinkWarning?.hint)
            #expect(!hint.contains("en7") && !hint.contains("private"))
            if issue == "uplink_uncertain" {
                #expect(hint.contains("Disconnect and reconnect this profile"))
            }
            let capture = try read(code, capture: "dns_changed")
            #expect(capture.warning == "VPN DNS changed" && capture.uplinkWarning == nil)
            let recovering = try read(code, recovering: true)
            #expect(recovering.warning == nil && !recovering.isUp)
        }
        for code in ["null", "{}", "45", "\"future-state\""] {
            let tunnel = try read(code)
            #expect(tunnel.warning == nil && tunnel.isUp)
        }
    }

    @Test func noAutomaticProbeForAmbiguousMove() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            echo "$1" >> calls
            case "$1" in
                disconnect) echo '{"ok":true,"data":{}}' ;;
                status) echo '{"ok":true,"data":{"state":"down","since":"2026-10-21T00:00:00Z"}}' ;;
                *) exit 1 ;;
            esac
            """)
        let model = AppModel(cli: CLI(binary: f.directory.appendingPathComponent("celare")))
        model.nodesLoaded = true
        model.nodes = [NodeView(name: "home", source: "config", protocol: "continuity",
                                address: "192.0.2.10", port: 8443, transport: nil, security: nil)]
        let json = #"{"node":"home","state":"up","since":0,"system":{"uplinkWarning":"uplink_uncertain"}}"#
        model.tunnel = try JSONDecoder().decode(Tunnel.self, from: Data(json.utf8))
        #expect(model.phase == .ready && model.tunnel?.hasSession == true)
        await model.measureIfStale()
        #expect(f.read("calls") == nil)
        await model.disconnect()
        #expect(f.read("calls") == "disconnect\nstatus\n")
        #expect(model.tunnel?.state == "down" && model.tunnel?.warning == nil)
    }

    @Test func lastProfileRemovalNeverHidesDisconnectOrRecovery() throws {
        let model = AppModel()
        model.nodesLoaded = true
        model.tunnel = try status(#""routes_missing""#)
        #expect(model.phase == .ready)
        model.tunnel = try status("null")
        #expect(model.phase == .ready)
        model.tunnel = try status("null", state: "down", recovering: true)
        #expect(model.phase == .ready)
        model.tunnel = try status("null", state: "down")
        #expect(model.phase == .needsNodes)
    }

    @Test func olderServicesAndRecoveryRemainCompatible() throws {
        let old = try JSONDecoder().decode(Tunnel.self, from: Data(#"{"state":"up","since":0}"#.utf8))
        #expect(old.isUp && old.hasSession)
        for issue in ["null", "42", #""unrecognized""#] {
            let t = try status(issue)
            #expect(t.isUp && t.captureWarning == nil)
        }
        let recovering = try status(#""routes_missing""#, state: "down", recovering: true)
        #expect(!recovering.hasSession && recovering.isRecovering && recovering.captureWarning == nil)
    }
}
