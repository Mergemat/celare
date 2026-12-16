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
            runner = ContinuitySetup(cli: CLI(binary: directory.appendingPathComponent("celare")), directories: [directory])
            try script("celare", "exit 99")
        }

        func script(_ name: String, _ body: String) throws {
            let file = directory.appendingPathComponent(name)
            let script = "#!/bin/sh\nset -eu\ncd \"${0%/*}\"\n" + body + "\n"
            try Data(script.utf8).write(to: file)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
        }

        func helper(_ body: String, version: String = "0.2.2", file: String = "continuity") throws {
            try script(file, """
                if [ "$1" = "--version" ]; then
                    echo 'continuity \(version) (abc123)'
                    exit 0
                fi
                \(body)
                """)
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
        try f.script("continuity", "echo touched > invoked")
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
        #expect(!f.runner.needsHomebrewInstall && f.runner.canInstall)
        var updates = [String]()
        try await f.runner.run(target: "root@[2001:db8::1]", name: "My VPS", port: 9443,
                               allPorts: true, fullTunnel: true) { updates.append($0) }
        #expect(updates.count == 4)
        #expect(!updates.joined().contains("sensitive"))
        #expect(f.read("args") == "setup\nroot@[2001:db8::1]\n--name\nMy VPS\n--port\n9443\n--all-ports\n--full-tunnel\n--yes\n--app\n")
        #expect(f.read("path")?.hasPrefix(f.directory.path + ":") == true)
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

    @Test func upgradeUsesTheExistingHomebrewPrefix() async throws {
        let first = try Fixture()
        defer { first.clean() }
        let second = try Fixture()
        defer { second.clean() }
        let runner = ContinuitySetup(cli: CLI(binary: first.directory.appendingPathComponent("celare")),
                                     directories: [first.directory, second.directory])
        try first.script("brew", "echo wrong > invoked\nexit 1")
        try second.helper("exit 1", version: "0.2.1")
        try second.script("brew", "echo \"$1\" > operation\n/bin/mv replacement continuity")
        try second.helper("echo '[ready]'", file: "replacement")
        try await runner.run(target: "test", name: "Home", port: 8443, allPorts: false, fullTunnel: false) { _ in }
        #expect(first.read("invoked") == nil)
        #expect(second.read("operation") == "upgrade\n")
    }

    @Test func installAndUpgradeAreVersionChecked() async throws {
        for good in ["0.2.2", "v0.2.3", "0.10.0", "1.0.0"] { #expect(ContinuitySetup.supported(good)) }
        for bad in ["0.1.0", "0.1.1", "0.1.9", "0.2.0", "v0.2.1", "0.2.2-rc1", "dev", "0.2", "0.2.01", "0.2.0 junk"] { #expect(!ContinuitySetup.supported(bad)) }
        for old in [false, true] {
            let f = try Fixture()
            defer { f.clean() }
            #expect(f.runner.needsHomebrewInstall && !f.runner.canInstall)
            if old {
                let cellar = f.directory.appendingPathComponent("Cellar/continuity/0.1.0/bin", isDirectory: true)
                try FileManager.default.createDirectory(at: cellar, withIntermediateDirectories: true)
                try f.helper("exit 91", version: "0.1.0", file: "Cellar/continuity/0.1.0/bin/continuity")
                try FileManager.default.createSymbolicLink(at: f.directory.appendingPathComponent("continuity"),
                                                          withDestinationURL: cellar.appendingPathComponent("continuity"))
            }
            try f.script("brew", "echo \"$*\" > operation\n/bin/mv replacement continuity")
            try f.helper("printf '%s\\n' \"$@\" > args\necho '[ready]'", file: "replacement")
            #expect(f.runner.needsHomebrewInstall && f.runner.canInstall)
            try await f.runner.run(target: "test", name: "Home", port: 8443, allPorts: false, fullTunnel: false) { _ in }
            #expect(f.read("operation") == (old ? "upgrade" : "install") + " mergemat/tap/continuity\n")
            #expect(f.read("args") == "setup\ntest\n--name\nHome\n--port\n8443\n--yes\n--app\n")
        }
        let f = try Fixture()
        defer { f.clean() }
        try f.script("brew", "/bin/mv replacement continuity")
        try f.helper("echo touched > invoked", version: "0.1.0", file: "replacement")
        await #expect(throws: CLI.Failure.self) {
            try await f.runner.run(target: "test", name: "Home", port: 8443, allPorts: false, fullTunnel: false) { _ in }
        }
        #expect(f.read("invoked") == nil)
    }

    @Test func errorsStayPrivateAndSuccessNeedsAnAcknowledgement() async throws {
        let f = try Fixture()
        defer { f.clean() }
        for code in ["ssh_failed", "routing_required", "routing_mismatch", "probe_failed", "admin_required", "profile_taken",
                     "no_ipv4_route", "no_ipv6_route", "no_default_route",
                     "service_outdated", "config_invalid", "gateway_failed", "setup_failed", "private_key"] {
            try f.helper("echo 'SECRET'\necho '[error:\(code)]'\nexit 1")
            do {
                try await f.runner.run(target: "test", name: "Home", port: 8443, allPorts: false, fullTunnel: false) { _ in }
                Issue.record("Reported success for a failed helper")
            } catch let failure as CLI.Failure {
                #expect(failure.code == (code == "private_key" ? "setup_failed" : code))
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
}
