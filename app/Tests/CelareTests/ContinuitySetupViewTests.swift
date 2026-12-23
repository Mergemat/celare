import Foundation
import Testing
@testable import Celare

@MainActor
struct ContinuitySetupViewTests {
    private typealias Fixture = ContinuitySetupTests.Fixture

    private func makePairing(_ fixture: Fixture) throws -> ContinuityPairing {
        try fixture.script("celare", """
            echo "$*" >> calls
            case "$*" in
                'nodes list --json')
                    if [ -f dual ]; then
                        echo '{"data":[{"name":"My VPS","source":"config","protocol":"continuity","transport":"flow","address":"192.0.2.1","port":8444,"continuityAlternate":"[2001:db8::4]:8444"}]}'
                    elif [ -f retry ]; then
                        echo '{"data":[{"name":"My VPS","source":"config","protocol":"continuity","transport":"flow","address":"192.0.2.1","port":8444,"fullTunnel":true}]}'
                    else
                        echo '{"data":[{"name":"My VPS","source":"config","protocol":"continuity","transport":"flow","address":"192.0.2.1","port":8444}]}'
                    fi ;;
                'subs list --json') echo '{"data":[]}' ;;
                *) exit 99 ;;
            esac
            """)
        let model = AppModel(cli: CLI(binary: fixture.directory.appendingPathComponent("celare")))
        return ContinuityPairing(model: model, runner: fixture.runner)
    }

    @Test func verifySavedAddressesAndTheirPort() throws {
        var form = ContinuityForm()
        form.target = "root@192.0.2.1"
        form.alternate = " 2001:db8:0:0::4  "
        #expect(form.advancedSummary == "8444 · Web only · IPv4 + IPv6")
        var node = NodeView(name: "My VPS", source: "config", protocol: "continuity", address: "192.0.2.1",
                            port: 8444, transport: nil, security: nil)
        #expect(!form.matchesAddresses(node))
        node.continuityAlternate = "[2001:db8::4]:8444"
        #expect(form.matchesAddresses(node))
        node.continuityAlternate = "[2001:db8::4]:9443"
        #expect(!form.matchesAddresses(node))
        node.continuityAlternate = "[2001:db8::5]:8444"
        #expect(!form.matchesAddresses(node))
        form.alternate = ""
        #expect(!form.matchesAddresses(node))
        node.continuityAlternate = nil
        #expect(form.matchesAddresses(node))
        form.target = "192.0.2.2"
        #expect(!form.matchesAddresses(node))
    }

    @Test func advancedSummaryReflectsTheCurrentForm() {
        var form = ContinuityForm()
        #expect(form.advancedSummary == "8444 · Web only")
        form.port = " 9443 "
        form.allPorts = true
        #expect(form.advancedSummary == "9443 · All public ports")
        form.port = "65536"
        #expect(form.advancedSummary == "Invalid port · All public ports")
        #expect(!form.fullTunnel)
    }

    @Test func pairingIsExplicitAndRefreshesWithoutConnecting() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        try fixture.helper("echo \"$*\" >> attempts\necho '[ready]'")
        let pairing = try makePairing(fixture)
        #expect(pairing.form.profile == "My VPS" && pairing.form.gatewayPort == 8444)
        #expect(!pairing.form.fullTunnel && !pairing.form.allPorts && !pairing.advanced)
        pairing.start()
        #expect(pairing.task == nil && fixture.read("attempts") == nil)
        pairing.model.chosen = "Existing"
        pairing.form.target = "  vps-alias  "
        pairing.start()
        pairing.start()
        #expect(pairing.running)
        await pairing.task?.value
        #expect(pairing.stage == .paired && pairing.model.nodes.map(\.name) == ["My VPS"])
        #expect(pairing.model.chosen == "Existing")
        #expect(fixture.read("attempts") == "setup vps-alias --name My VPS --port 8444 --yes --app\n")
        #expect(fixture.read("calls") == "nodes list --json\nsubs list --json\n")
    }

    @Test func reloadChecksTheEarlierPairingDeadline() async throws {
        for (valid, expiry) in [(true, "2037-01-02T03:04:05Z"), (false, "2020-01-02T03:04:05Z")] {
            let fixture = try Fixture()
            defer { fixture.clean() }
            try fixture.helper("echo '[ready]'")
            let pairing = try makePairing(fixture)
            try fixture.script("celare", """
                echo "$*" >> calls
                case "$*" in
                    'nodes list --json')
                        echo '{"data":[{"name":"My VPS","source":"config","protocol":"continuity","transport":"flow","address":"192.0.2.1","port":8444,"continuityExpiresAt":"\(expiry)"}]}' ;;
                    'subs list --json') echo '{"data":[]}' ;;
                    *) exit 99 ;;
                esac
                """)
            pairing.model.chosen = "Existing"
            pairing.form.target = "192.0.2.1"
            pairing.start()
            await pairing.task?.value
            if valid {
                #expect(pairing.expiresAt == ISO8601DateFormatter().date(from: expiry))
                #expect(pairing.stage == .paired)
            } else if case .failed(let failure) = pairing.stage {
                #expect(failure.code == "pairing_expired")
                #expect(pairing.expiresAt == nil)
            } else {
                Issue.record("An expired local pairing should not appear ready")
            }
            #expect(pairing.model.chosen == "Existing")
            #expect(fixture.read("calls") == "nodes list --json\nsubs list --json\n")
        }
    }

    @Test func dualStackPairingChecksTheSavedEndpointWithoutSelectingIt() async throws {
        for installSecond in [true, false] {
            let fixture = try Fixture()
            defer { fixture.clean() }
            try fixture.helper((installSecond ? "touch dual\n" : "") + "echo '[ready]'")
            let pairing = try makePairing(fixture)
            pairing.model.chosen = "Existing"
            pairing.form.target = "192.0.2.1"
            pairing.form.alternate = " 2001:db8::4 "
            pairing.start()
            await pairing.task?.value
            if installSecond {
                #expect(pairing.stage == .paired)
            } else if case .failed(let failure) = pairing.stage {
                #expect(failure.code == "profile_unverified")
            } else {
                Issue.record("Missing the second address must fail verification")
            }
            #expect(pairing.model.chosen == "Existing")
            #expect(fixture.read("calls")?.contains("connect") == false)
        }
    }

    @Test func missingRouteReloadsTheProfileForTestingLater() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        try fixture.helper("echo '[error:no_ipv6_route]'\nexit 1")
        let pairing = try makePairing(fixture)
        pairing.form.target = "2001:db8::4"
        pairing.model.chosen = "Existing"
        pairing.start()
        await pairing.task?.value
        guard case .failed(let error) = pairing.stage else {
            Issue.record("Expected a missing route")
            return
        }
        #expect(error.code == "no_ipv6_route" && error.message.contains("IPv6"))
        #expect(pairing.model.nodes.map(\.name) == ["My VPS"])
        #expect(pairing.model.chosen == "Existing")
    }

    @Test func conflictShowsRoutingWithoutGrantingItAndKeepsErrorsUntilAnEdit() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        try fixture.helper("echo '[error:routing_required]'\nexit 1")
        let pairing = try makePairing(fixture)
        pairing.form.target = "test"
        pairing.start()
        await pairing.task?.value
        guard case .failed(let failure) = pairing.stage else {
            Issue.record("Expected a routing prompt")
            return
        }
        #expect(failure.code == "routing_required" && pairing.advanced)
        #expect(!pairing.form.fullTunnel)
        pairing.form.target = "test"
        #expect(pairing.stage == .failed(failure))
        pairing.form.fullTunnel = true
        #expect(pairing.stage == .editing)
        try fixture.helper("echo \"$*\" > retry\necho '[ready]'")
        pairing.start()
        await pairing.task?.value
        #expect(pairing.stage == .paired)
        #expect(fixture.read("retry")?.contains("--full-tunnel") == true)
    }

    @Test func savedProfileConflictShowsOriginalSettingsWithoutChangingThem() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        try fixture.helper("echo '[error:profile_taken]'\nexit 1")
        let pairing = try makePairing(fixture)
        pairing.form.target = "test"
        pairing.form.port = "9443"
        pairing.start()
        await pairing.task?.value
        guard case .failed(let failure) = pairing.stage else {
            Issue.record("Expected a profile conflict")
            return
        }
        #expect(failure.code == "profile_taken" && pairing.advanced)
        #expect(failure.hint?.contains("Gateway port and Access") == true)
        #expect(pairing.form.port == "9443" && !pairing.form.allPorts)
        #expect(pairing.form.profile == "My VPS" && fixture.read("calls") == nil)
    }

    @Test func olderTransportCannotConfirmAFlowPairing() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        let pairing = try makePairing(fixture)
        try fixture.helper("echo '[ready]'")
        try fixture.script("celare", """
            case "$*" in
                'nodes list --json') echo '{"data":[{"name":"My VPS","source":"config","protocol":"continuity","transport":"session","address":"192.0.2.1","port":8444}]}' ;;
                'subs list --json') echo '{"data":[]}' ;;
                *) exit 99 ;;
            esac
            """)
        pairing.form.target = "192.0.2.1"
        pairing.start()
        await pairing.task?.value
        guard case .failed(let failure) = pairing.stage else {
            Issue.record("Expected Flow profile verification to fail")
            return
        }
        #expect(failure.code == "profile_unverified")
    }

    @Test func aReadyHelperCannotHideASavedRoutingMismatch() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        try fixture.helper("touch retry\necho '[ready]'")
        let pairing = try makePairing(fixture)
        pairing.form.target = "test"
        pairing.start()
        await pairing.task?.value
        guard case .failed(let error) = pairing.stage else {
            Issue.record("A different routing mode must not be announced as ready")
            return
        }
        #expect(error.code == "routing_mismatch" && pairing.advanced)
        #expect(!pairing.form.fullTunnel && pairing.model.chosen == nil)
    }

    @Test func staleResultsCannotConfirmAnUnreadableProfile() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        try fixture.helper("echo '[ready]'")
        let pairing = try makePairing(fixture)
        pairing.form.target = "test"
        #expect(await pairing.model.refreshNodes())
        try fixture.script("celare", "exit 1")
        pairing.start()
        await pairing.task?.value
        guard case .failed(let error) = pairing.stage else {
            Issue.record("Stale profile cache confirmed a pairing")
            return
        }
        #expect(error.code == "profile_unverified" && pairing.model.chosen == nil)
    }

    @Test func failedProbeReloadsTheSavedProfileWithoutClaimingSuccess() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        try fixture.helper("echo '[error:probe_failed]'\nexit 1")
        let pairing = try makePairing(fixture)
        pairing.form.target = "test"
        pairing.start()
        await pairing.task?.value
        #expect(pairing.model.nodes.map(\.name) == ["My VPS"])
        #expect(fixture.read("calls") == "nodes list --json\nsubs list --json\n")
        guard case .failed(let failure) = pairing.stage else {
            Issue.record("A saved profile alone must not indicate success")
            return
        }
        #expect(failure.code == "probe_failed")
    }

    @Test func stoppingLeavesSettingsForRetry() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        try fixture.helper("exit 99")
        let pairing = try makePairing(fixture)
        pairing.form.target = "test"
        pairing.form.port = "9443"
        pairing.start()
        pairing.stop()
        await pairing.task?.value
        #expect(!pairing.running && pairing.form.port == "9443")
        #expect(fixture.read("calls") == nil)
        guard case .failed(let failure) = pairing.stage else {
            Issue.record("Expected a cancellation message")
            return
        }
        #expect(failure.code == "cancelled")
    }

    @Test func updatingUsesTheExistingProfileOnlyWhenIdle() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        try fixture.helper("echo \"$*\" >> attempts\necho '[version:0.2.6:0.3.2]'\necho '[ready]'")
        let model = try makePairing(fixture).model
        let node = NodeView(name: "My VPS", source: "config", protocol: "continuity", address: "192.0.2.1",
                            port: 8444, transport: "exchange", security: nil)
        let pairing = ContinuityPairing(model: model, runner: fixture.runner, updating: node)
        #expect(pairing.form.host == node.address && pairing.form.profile == node.name)
        model.tunnel = Tunnel(state: "up", node: node.name, since: .now, pending: nil,
                              version: "test", lastNode: node.name, system: nil)
        pairing.start()
        #expect(pairing.blocked != nil && pairing.task == nil && fixture.read("attempts") == nil)
        model.tunnel = nil
        model.chosen = "Other"
        pairing.form.target = "home"
        pairing.start()
        #expect(model.busy != nil)
        await pairing.task?.value
        #expect(pairing.stage == .paired && pairing.version == "Flow 0.2.6 → 0.3.2")
        #expect(model.chosen == "Other" && model.busy == nil)
        #expect(fixture.read("attempts") == "setup home --name My VPS --upgrade-gateway --yes --app\n")
    }
}
