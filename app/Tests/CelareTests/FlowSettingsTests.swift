import Foundation
import Testing
@testable import Celare

@MainActor
struct FlowSettingsTests {
    typealias Fixture = ContinuitySetupTests.Fixture

    private var saved: NodeView {
        NodeView(name: "Home", source: "config", protocol: "continuity", address: "192.0.2.1",
                 port: 8444, transport: "flow", security: "tls", fullTunnel: true,
                 continuityAlternate: "[2001:db8::2]:8444",
                 flowSettings: FlowSettings(allPorts: true, prefer: "ipv6", cover: "example.org", coverPort: 9443, dns: "https://9.9.9.9/dns-query"))
    }

    @Test func editorKeepsUnchangedSettingsAndResetsExplicitly() async throws {
        let f = try Fixture()
        defer { f.clean() }
        try f.helper("printf '%s\\n' \"$@\" > args\necho '[ready]'")
        let pairing = ContinuityPairing(model: AppModel(cli: CLI(binary: f.directory.appendingPathComponent("celare"))), runner: f.runner, updating: saved, editing: true)
        var form = pairing.form
        #expect(!form.hasChanges)
        #expect(form.flow.coverPort == "9443" && form.secondIP == "2001:db8::2")
        form.flow.dns = ""
        #expect(form.hasChanges)
        try await f.runner.run(target: "alias", name: "Home", port: 8444, allPorts: true, fullTunnel: true,
                               alternate: form.secondIP, flow: form.flow) { _ in }
        #expect(f.read("args") == "edit\nalias\n--name\nHome\n--dns\ndefault\n--yes\n--app\n")
        form.flow.cover = ""
        form.flow.address = "192.0.2.2"
        try await f.runner.run(target: "alias", name: "Home", port: 8500, allPorts: false, fullTunnel: false, flow: form.flow) { _ in }
        #expect(f.read("args") == "edit\nalias\n--name\nHome\n--address\n192.0.2.2\n--port\n8500\n--alternate\nnone\n--all-ports=false\n--full-tunnel=false\n--prefer\nauto\n--cover\ndefault\n--dns\ndefault\n--yes\n--app\n")
    }

    @Test func pairingSendsAndValidatesSettings() async throws {
        let f = try Fixture()
        defer { f.clean() }
        try f.helper("printf '%s\\n' \"$@\" > args\necho '[ready]'")
        var flow = FlowInput()
        flow.prefer = "ipv4"
        flow.cover = "Store.Example"
        flow.coverPort = "8443"
        flow.dns = "https://9.9.9.9/dns-query"
        try await f.runner.run(target: "192.0.2.1", name: "Home", port: 8444, allPorts: true, fullTunnel: false,
                               alternate: "2001:db8::1", flow: flow) { _ in }
        #expect(f.read("args")?.contains("--prefer\nipv4\n--cover\nstore.example:8443\n--dns\nhttps://9.9.9.9/dns-query") == true)
        flow.cover = "https://example.org"
        #expect(throws: CLI.Failure.self) { try flow.arguments(alternate: "") }
        flow.cover = "example.org"
        flow.coverPort = "65536"
        #expect(throws: CLI.Failure.self) { try flow.arguments(alternate: "") }
        flow.coverPort = "443"
        flow.dns = "https://127.0.0.1/dns-query"
        #expect(throws: CLI.Failure.self) { try flow.arguments(alternate: "") }
    }
}
