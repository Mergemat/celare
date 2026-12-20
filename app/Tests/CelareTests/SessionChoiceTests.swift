import Foundation
import Testing
@testable import Celare

@MainActor
struct SessionChoiceTests {
    private let item = NodeView(name: "--Profile", source: "config", protocol: "continuity",
                                address: "192.0.2.2", port: 8443, transport: nil, security: nil)

    private func model(_ f: ContinuitySetupTests.Fixture) -> AppModel {
        let model = AppModel(cli: CLI(binary: f.directory.appendingPathComponent("celare")))
        model.tunnel = Tunnel(state: "up", node: item.name, since: .now, pending: nil,
                              version: nil, lastNode: item.name, system: nil)
        model.nodes = [item]
        model.nodesLoaded = true
        model.chosen = item.name
        return model
    }

    @Test func saveVerifiesWithoutReconnecting() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            echo "$*" >> calls
            case "$1 $2" in
            'nodes transport') echo '{"data":{"verified":true,"changed":true,"transport":"session"}}' ;;
            'nodes list') echo '{"data":[{"name":"--Profile","source":"config","protocol":"continuity","address":"192.0.2.2","port":8443,"transport":"session","security":"tls"}]}' ;;
            'subs list') echo '{"data":[]}' ;;
            *) exit 1 ;;
            esac
            """)
        let m = model(f)
        let started = m.tunnel?.since
        #expect(m.canSaveTransport(for: item))
        await m.saveTransport(for: item, session: true)
        #expect(m.tunnel?.since == started && m.tunnel?.node == item.name && m.chosen == item.name)
        #expect(m.error == nil && m.busy == nil)
        #expect(m.nodes.first?.summary == "Continuity · Session · TLS")
        #expect(m.nodes.first?.usesSession == true)
        #expect(!m.canSaveTransport(for: item))
        #expect(f.read("calls") == "nodes transport --json -- --Profile session\nnodes list --json\nsubs list --json\n")
    }

    @Test func noChangeOnFailureOrOverlap() async throws {
        let f = try ContinuitySetupTests.Fixture()
        defer { f.clean() }
        try f.script("celare", """
            echo "$*" >> calls
            echo '{"error":{"code":"transport_check_failed","message":"Could not verify."}}'
            exit 1
            """)
        let m = model(f)
        await m.saveTransport(for: item, session: false)
        m.downloading = item.name
        await m.saveTransport(for: item, session: true)
        m.downloading = nil
        m.busy = "Updating…"
        await m.saveTransport(for: item, session: true)
        m.busy = nil
        #expect(f.read("calls") == nil)
        await m.saveTransport(for: item, session: true)
        #expect(m.error?.code == "transport_check_failed")
        #expect(m.nodes == [item] && m.notice == nil && m.busy == nil)
        #expect(f.read("calls") == "nodes transport --json -- --Profile session\n")
        for (source, proto) in [("config", "vless"), ("subscription:demo", "continuity")] {
            let other = NodeView(name: "Other", source: source, protocol: proto,
                                 address: "192.0.2.1", port: 443, transport: nil, security: nil)
            #expect(!other.supportsSessionChoice)
        }
    }
}

@Test func flowHasOneTransport() {
    let node = NodeView(name: "Server", source: "config", protocol: "continuity",
                        address: "192.0.2.1", port: 8444, transport: "flow", security: "tls")
    #expect(!node.supportsSessionChoice)
    #expect(Names.transport("flow") == "Flow")
}
