import Foundation
import Testing
@testable import Celare

@MainActor
struct ContinuitySetupTests {
    struct Fixture {
        let directory: URL
        let runner: ContinuitySetup

        init() throws {
            directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("Celare's test \(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            runner = ContinuitySetup(cli: CLI(binary: directory.appendingPathComponent("celare")), resources: directory)
            try script("celare", "exit 99")
        }

        func script(_ name: String, _ body: String) throws {
            let target = name == "celare" ? "celare-cli" : name
            let file = directory.appendingPathComponent(target)
            let script = "#!/bin/sh\nset -eu\ncd \"${0%/*}\"\n" + body + "\n"
            try Data(script.utf8).write(to: file)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
            if name == "celare" {
                try writeDispatcher()
            }
        }

        func helper(_ body: String) throws {
            try Data().write(to: directory.appendingPathComponent("continuity-gateways.tar.gz"))
            try script("continuity-helper", body)
            try writeDispatcher()
        }

        private func writeDispatcher() throws {
            let file = directory.appendingPathComponent("celare")
            let body = """
                #!/bin/sh
                set -eu
                dir="${0%/*}"
                if [ "${1-}" = "continuity" ] && [ -x "$dir/continuity-helper" ]; then
                    shift
                    exec "$dir/continuity-helper" "$@"
                fi
                exec "$dir/celare-cli" "$@"
                """
            try Data(body.utf8).write(to: file)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
        }

        func read(_ file: String) -> String? {
            try? String(contentsOf: directory.appendingPathComponent(file), encoding: .utf8)
        }

        func clean() { try? FileManager.default.removeItem(at: directory) }
    }

    @Test func validationMatchesSetupBeforeRunningAnything() async throws {
        let f = try Fixture()
        defer { f.clean() }
        try f.script("brew", "echo touched > invoked")
        try f.helper("echo touched > invoked")
        for target in ["root@example.test", "work-box", "root@192.0.2.1", "root@[2001:db8::1]", "2001:db8::2"] {
            try ContinuitySetup.validate(target: target, name: "東京 3_Main.home", port: 1024)
        }
        let invalid = ["", "-oProxyCommand=oops", "user@-host", "user:password@example.test", "user@a@b",
                       "host\n", "host:22", "host;echo", "user@$(echo)", "root@::1", "127.0.0.1",
                       "[ff00::1]", "[::ffff:192.0.2.1]", "fe80::1%en0", "a\u{0}b", "192.0.2.999"]
        for (target, name, port) in invalid.map({ ($0, "Home", 8443) }) + [
            ("server", "';exit", 8443), ("server", "--yes", 8443), ("server", "Home ", 8443),
            ("server", "Home\n", 8443), ("server", String(repeating: "家", count: 49), 8443),
            ("server", "Work/Home", 8443), ("server", "Home", 1023), ("server", "Home", 65536)
        ] {
            await #expect(throws: CLI.Failure.self) {
                try await f.runner.run(target: target, name: name, port: port, allPorts: false, fullTunnel: false) { _ in }
            }
            #expect(throws: CLI.Failure.self) {
                try f.runner.terminalCommand(target: target, name: name, port: port, allPorts: false, fullTunnel: false)
            }
        }
        #expect(f.read("invoked") == nil)
    }

    @Test func secondAddressNeedsOnePublicIPOfEachFamily() async throws {
        let f = try Fixture()
        defer { f.clean() }
        try f.helper("touch called")
        for (first, other) in [("vps", "2001:db8::2"), ("192.0.2.1", "198.51.100.3"),
                               ("2001:db8::2", "::ffff:192.0.2.1"), ("192.0.2.1", "fd00::1"),
                               ("192.0.2.1", "[2001:db8::2]:8443"), ("192.0.2.1", "fe80::1%en0"),
                               ("192.0.2.1", "--full-tunnel"), ("192.0.2.1", "2001:db8::2\n"),
                               ("192.0.2.1", "::"), ("10.1.2.3", "2001:db8::2"),
                               ("2001:db8::2", "100.64.0.1"), ("192.0.2.1", "ff02::1"),
                               ("192.0.2.1", "2001:1ff::1"), ("192.0.2.1", "2002::1"),
                               ("192.0.2.1", "64:ff9b::ffff:1"), ("2001:db8::2", "198.19.255.255"),
                               ("2001:db8::2", "192.0.0.9"), ("2001:db8::2", "192.88.99.1")] {
            do {
                try await f.runner.run(target: first, name: "My VPS", port: 8443, allPorts: false,
                                       fullTunnel: false, alternate: other) { _ in }
                Issue.record("Accepted \(first) with \(other)")
            } catch let error as CLI.Failure {
                #expect(error.code == "invalid_target" || error.code == "invalid_alternate")
            }
        }
        #expect(!FileManager.default.fileExists(atPath: f.directory.appendingPathComponent("called").path))
    }

    @Test func bundledHelperReceivesBothAddresses() async throws {
        let f = try Fixture()
        defer { f.clean() }
        try f.helper("printf '%s\\n' \"$@\" > args\necho '[ready]'")
        try await f.runner.run(target: "root@[2001:db8::2]", name: "Home", port: 9443, allPorts: true,
                               fullTunnel: false, alternate: "192.0.2.1") { _ in }
        #expect(f.read("args") == "setup\nroot@[2001:db8::2]\n--name\nHome\n--port\n9443\n--alternate\n192.0.2.1\n--all-ports\n--yes\n--app\n")
    }

    @Test func secondAddressSurvivesInteractiveRetry() async throws {
        let f = try Fixture()
        defer { f.clean() }
        try f.helper("echo '[error:ssh_failed]'\nexit 1")
        do {
            try await f.runner.run(target: "192.0.2.1", name: "Home", port: 8443,
                                   allPorts: false, fullTunnel: false, alternate: "2001:db8::2") { _ in }
            Issue.record("Expected an SSH error")
        } catch let error as CLI.Failure { #expect(error.code == "ssh_failed") }
        let command = try f.runner.terminalCommand(target: "192.0.2.1", name: "Home", port: 8443,
                                                  allPorts: false, fullTunnel: false, alternate: "2001:db8::2")
        #expect(command.contains("'continuity' 'setup'") && command.contains("'--alternate' '2001:db8::2'"))
    }

    @Test func setupUsesValidatedArgumentsAndBoundedProgress() async throws {
        let f = try Fixture()
        defer { f.clean() }
        try f.helper("""
            printf '%s\\n' "$@" > args
            printf '%s' "$PATH" > path
            test -z "${CELARE_CONFIG_DIR-}${CELARE_SOCKET-}${CELARE_CLI-}"
            echo '[1/4] sensitive first stage'
            /usr/bin/yes SECRET | /usr/bin/head -c 200000 >&2
            /usr/bin/yes X | /usr/bin/head -c 200000 | /usr/bin/tr -d '\\n'
            echo '[error:ssh_failed]'
            echo '[2/4] sensitive second stage'
            echo '[3/4]'
            echo '[4/4]'
            echo '[ready]'
            """)
        var updates = [String]()
        try await f.runner.run(target: "root@[2001:db8::1]", name: "My VPS", port: 9443,
                               allPorts: true, fullTunnel: true) { updates.append($0) }
        #expect(updates.count == 4)
        #expect(!updates.joined().contains("sensitive"))
        #expect(f.read("args") == "setup\nroot@[2001:db8::1]\n--name\nMy VPS\n--port\n9443\n--all-ports\n--full-tunnel\n--yes\n--app\n")
        #expect(f.read("path") == "/usr/bin:/bin:/usr/sbin:/sbin")
        #expect(throws: CLI.Failure.self) {
            try f.runner.terminalCommand(target: "test", name: "Home", port: 8443, allPorts: false, fullTunnel: false)
        }
        try f.helper("echo '[error:ssh_failed]'\nexit 1")
        await #expect(throws: CLI.Failure.self) {
            try await f.runner.run(target: "root@[2001:db8::1]", name: "My VPS", port: 9443,
                                   allPorts: true, fullTunnel: true) { _ in }
        }
        let command = try f.runner.terminalCommand(target: "root@[2001:db8::1]", name: "My VPS", port: 9443,
                                                   allPorts: true, fullTunnel: true)
        #expect(command.contains("'My VPS'") && command.contains("'--full-tunnel'") && command.contains("'--all-ports'"))
        #expect(command.contains("'\\''") && command.contains("CELARE_CONFIG_DIR") && command.contains("CELARE_SOCKET"))
        #expect(!command.contains("--yes") && !command.contains("--app"))
    }

    @Test func relativeBundleResourcesResolveToTheInstalledCLI() async throws {
        let f = try Fixture()
        defer { f.clean() }
        try f.helper("echo '[ready]'")
        let resources = URL(fileURLWithPath: f.directory.lastPathComponent, isDirectory: true,
                            relativeTo: f.directory.deletingLastPathComponent())
        let runner = ContinuitySetup(cli: CLI(binary: f.directory.appendingPathComponent("celare")), resources: resources)
        try await runner.run(target: "test", name: "Home", port: 8444, allPorts: false, fullTunnel: false) { _ in }
    }

    @Test func missingBundledHelperNeverRunsHomebrew() async throws {
        let f = try Fixture()
        defer { f.clean() }
        try f.script("brew", "touch called")
        do {
            try await f.runner.run(target: "test", name: "Home", port: 8444, allPorts: false, fullTunnel: false) { _ in }
            Issue.record("Expected missing helper")
        } catch let error as CLI.Failure {
            #expect(error.code == "helper_missing")
        }
        #expect(f.read("called") == nil)
    }

    @Test func errorsStayPrivateAndSuccessNeedsAnAcknowledgement() async throws {
        let f = try Fixture()
        defer { f.clean() }
        for code in ["ssh_failed", "routing_required", "routing_mismatch", "probe_failed", "admin_required", "profile_taken",
                     "no_ipv4_route", "no_ipv6_route", "no_default_route",
                     "service_outdated", "config_invalid", "port_taken", "gateway_failed", "pairing_expired", "setup_failed", "private_key"] {
            try f.helper("echo 'SECRET'\necho '[error:\(code)]'\nexit 1")
            do {
                try await f.runner.run(target: "test", name: "Home", port: 8443, allPorts: false, fullTunnel: false) { _ in }
                Issue.record("Reported success for a failed helper")
            } catch let failure as CLI.Failure {
                #expect(failure.code == (code == "private_key" ? "setup_failed" : code))
                if code == "pairing_expired" {
                    #expect(failure.message.contains("expired"))
                    #expect(failure.hint?.contains("can’t renew") == true)
                }
                #expect(!String(describing: failure).contains("SECRET") && !String(describing: failure).contains("private_key"))
            }
        }
        for body in ["exit 0", "echo '[ready]'; exit 1", "echo '[ready] extra'", "echo '[ready]'; echo extra",
                     "echo '[ready]'; printf extra", "echo '[error:ssh_failed]'; echo '[ready]'"] {
            try f.helper(body)
            await #expect(throws: CLI.Failure.self) {
                try await f.runner.run(target: "test", name: "Home", port: 8443, allPorts: false, fullTunnel: false) { _ in }
            }
        }
    }

    @Test func cancellationStopsTheLocalHelper() async throws {
        let f = try Fixture()
        defer { f.clean() }
        try f.helper("echo started > signal\nexec /bin/sleep 5")
        let task = Task {
            try await f.runner.run(target: "test", name: "Home", port: 8443, allPorts: false, fullTunnel: false) { _ in }
        }
        for _ in 0..<100 where f.read("signal") == nil {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(f.read("signal") != nil)
        task.cancel()
        await #expect(throws: CancellationError.self) { try await task.value }
    }

    @Test func gatewayUpdatesRequireAVersionAndConfirmation() async throws {
        let fixture = try Fixture()
        defer { fixture.clean() }
        for body in ["[ready]", "[version:dev:0.3.2]", "[version:bad:0.3.2]\n[ready]",
                     "[version:dev:0.3.2]\n[error:rolled_back]\n[ready]"] {
            try fixture.helper("echo '\(body)'")
            await #expect(throws: CLI.Failure.self) {
                try await fixture.runner.run(target: "home", name: "Home", port: 8444, allPorts: false,
                                             fullTunnel: false, update: true) { _ in }
            }
        }
        try fixture.helper("echo '[version:0.3.2:0.3.2]'\necho '[ready]'")
        let version = try await fixture.runner.run(target: "home", name: "Home", port: 8444, allPorts: false,
                                                   fullTunnel: false, update: true) { _ in }
        #expect(version == "Flow 0.3.2 is up to date")
    }
}
