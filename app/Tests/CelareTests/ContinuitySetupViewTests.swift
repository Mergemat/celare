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
                    if [ -f retry ]; then
                        echo '{"data":[{"name":"My VPS","source":"config","protocol":"continuity","address":"192.0.2.1","port":8443,"fullTunnel":true}]}'
                    else
                        echo '{"data":[{"name":"My VPS","source":"config","protocol":"continuity","address":"192.0.2.1","port":8443}]}'
                    fi ;;
                'subs list --json') echo '{"data":[]}' ;;
                *) exit 99 ;;
            esac
            """)
        let model = AppModel(cli: CLI(binary: fixture.directory.appendingPathComponent("celare")))
        return ContinuityPairing(model: model, runner: fixture.runner)
    }

    @Test func advancedSummaryReflectsTheCurrentForm() {
        var form = ContinuityForm()
        #expect(form.advancedSummary == "8443 · Web only")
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
        #expect(pairing.form.profile == "My VPS" && pairing.form.gatewayPort == 8443)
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
        #expect(fixture.read("attempts") == "setup vps-alias --name My VPS --port 8443 --yes --app\n")
        #expect(fixture.read("calls") == "nodes list --json\nsubs list --json\n")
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
}
