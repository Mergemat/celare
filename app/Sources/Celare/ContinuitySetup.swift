import Darwin
import Foundation
import Network
import os

/// The helper owns provisioning, credentials and profile edits. Celare consumes
/// only its fixed app protocol and never connects the new profile automatically.
struct ContinuitySetup: Sendable {
    private let cli: CLI
    private let directories: [URL]
    private let interactiveHelper = OSAllocatedUnfairLock(initialState: Optional<URL>.none)

    init(cli: CLI) {
        self.init(cli: cli, directories: ["/opt/homebrew/bin", "/usr/local/bin"].map { URL(fileURLWithPath: $0) })
    }

    // Tests substitute private directories with fixture executables.
    init(cli: CLI, directories: [URL]) {
        self.cli = cli
        self.directories = directories
    }

    private func executables(_ name: String) -> [URL] {
        directories.map { $0.appendingPathComponent(name) }.filter {
            FileManager.default.isExecutableFile(atPath: $0.path)
                && (try? $0.resolvingSymlinksInPath().resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true
        }
    }

    // The form can inspect Homebrew links without running any code before
    // submission. Always verify the executable itself before starting setup.
    private static func outdated(_ helper: URL, dualStack: Bool) -> Bool {
        let parts = helper.resolvingSymlinksInPath().pathComponents
        guard let i = parts.lastIndex(of: "Cellar"), parts.count > i + 2, parts[i + 1] == "continuity" else { return false }
        return !supported(String(parts[i + 2].prefix { $0 != "_" }), dualStack: dualStack)
    }

    static func supported(_ version: String, dualStack: Bool = false) -> Bool {
        guard let match = version.wholeMatch(of: /v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)/),
              let major = Int(match.1), let minor = Int(match.2), let patch = Int(match.3) else { return false }
        return (major, minor, patch) >= (0, 2, dualStack ? 4 : 2)
    }

    func needsHomebrewInstall(dualStack: Bool) -> Bool {
        !executables("continuity").contains { !Self.outdated($0, dualStack: dualStack) }
    }

    func canInstall(dualStack: Bool) -> Bool {
        !needsHomebrewInstall(dualStack: dualStack) || !executables("brew").isEmpty
    }

    static func validate(target: String, name: String, port: Int, alternate: String = "") throws {
        func validAlias(_ value: String) -> Bool {
            value.wholeMatch(of: /[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}/) != nil
        }
        func validHost(_ value: String) -> Bool {
            if value.contains(":") {
                let ip = value.hasPrefix("[") && value.hasSuffix("]") ? String(value.dropFirst().dropLast()) : value
                guard ip.wholeMatch(of: /[0-9A-Fa-f:.]{2,45}/) != nil, let address = IPv6Address(ip) else { return false }
                return !address.isAny && !address.isLoopback && !address.isIPv4Mapped && !address.isLinkLocal && !address.isMulticast
            }
            guard validAlias(value) else { return false }
            if value.contains("."), value.wholeMatch(of: /[0-9.]+/) != nil {
                guard let ip = IPv4Address(value) else { return false }
                return ip != .any && ip != .broadcast && !ip.isLoopback && !ip.isLinkLocal && !ip.isMulticast
            }
            return true
        }
        let parts = target.components(separatedBy: "@")
        guard target.utf8.allSatisfy({ $0 < 128 }), parts.count <= 2,
              parts.count == 1 || validAlias(parts[0]), validHost(parts.last ?? "") else {
            throw CLI.Failure(code: "invalid_target", message: "Enter an SSH alias, hostname or VPS IP.",
                              hint: "Use a login such as root@server.example with no password or port.")
        }
        if !alternate.isEmpty {
            guard let primary = GatewayAddress(target: target) else {
                throw CLI.Failure(code: "invalid_target", message: "Use the VPS IP to pair two addresses.",
                                  hint: "Enter the first public IP in place of the SSH alias.")
            }
            guard let other = GatewayAddress(alternate), primary.isIPv6 != other.isIPv6 else {
                throw CLI.Failure(code: "invalid_alternate", message: "Check the second IP.",
                                  hint: "Use a public IPv4 and IPv6 address on the same VPS.")
            }
        }
        let scalars = name.unicodeScalars
        guard (1...48).contains(scalars.count), name.last != " ",
              name.wholeMatch(of: /[\p{L}\p{N}][\p{L}\p{N} ._-]{0,47}/.matchingSemantics(.unicodeScalar)) != nil else {
            throw CLI.Failure(code: "invalid_name", message: "Choose a profile name of 1–48 characters.",
                              hint: "Start with a letter or number. Spaces, periods, hyphens and underscores are allowed.")
        }
        guard (1024...65535).contains(port) else {
            throw CLI.Failure(code: "invalid_port", message: "Use a gateway port from 1024 to 65535.", hint: nil)
        }
    }

    private func arguments(target: String, name: String, port: Int, allPorts: Bool, fullTunnel: Bool, alternate: String = "") throws -> [String] {
        try Self.validate(target: target, name: name, port: port, alternate: alternate)
        guard getuid() != 0, geteuid() != 0 else {
            throw CLI.Failure(code: "root", message: "Run Celare as your regular Mac user.", hint: nil)
        }
        let dir = cli.binary.deletingLastPathComponent()
        guard cli.binary.isFileURL, cli.binary.lastPathComponent == "celare",
              !dir.path.contains(":"), dir.path.rangeOfCharacter(from: .controlCharacters) == nil,
              FileManager.default.isExecutableFile(atPath: cli.binary.path),
              (try? cli.binary.resolvingSymlinksInPath().resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
              directories.contains(dir) || Bundle.main.url(forResource: "celare", withExtension: nil) == cli.binary else {
            throw CLI.Failure(code: "cli_missing", message: "Couldn’t find Celare’s bundled command.", hint: "Reinstall Celare.")
        }
        var args = ["setup", target, "--name", name, "--port", String(port)]
        if !alternate.isEmpty { args += ["--alternate", alternate] }
        if allPorts { args.append("--all-ports") }
        if fullTunnel { args.append("--full-tunnel") }
        return args
    }

    private func path(for executable: URL) -> String {
        [cli.binary.deletingLastPathComponent().path, executable.deletingLastPathComponent().path,
         "/usr/bin", "/bin", "/usr/sbin", "/sbin"].joined(separator: ":")
    }

    private func verifiedHelper(dualStack: Bool) async throws -> URL? {
        for helper in executables("continuity") {
            let result = try await execute(helper, ["--version"], timeout: 5)
            if result.success, let version = result.version, Self.supported(version, dualStack: dualStack) {
                return helper
            }
        }
        return nil
    }

    private func prepare(dualStack: Bool, progress: @escaping @MainActor @Sendable (String) -> Void) async throws -> URL {
        if let helper = try await verifiedHelper(dualStack: dualStack) { return helper }
        let existing = executables("continuity").map { $0.deletingLastPathComponent() }
        let brews = executables("brew")
        // An Intel installation can coexist with native Apple Silicon Homebrew.
        let owner = brews.first { existing.contains($0.deletingLastPathComponent()) }
        guard let brew = owner ?? brews.first else {
            throw CLI.Failure(code: "brew_missing", message: "Homebrew is needed to install Continuity.",
                              hint: "Install Homebrew and try again.")
        }
        await progress(owner == nil ? "Installing Continuity…" : "Updating Continuity…")
        let result = try await execute(brew, [owner == nil ? "install" : "upgrade", "mergemat/tap/continuity"], timeout: 600)
        guard result.success, let installed = try await verifiedHelper(dualStack: dualStack) else {
            throw CLI.Failure(code: "install_failed", message: "Homebrew couldn’t prepare Continuity.",
                              hint: "Check that Homebrew can install Continuity \(dualStack ? "0.2.4" : "0.2.2") or later.")
        }
        return installed
    }

    func run(target: String, name: String, port: Int, allPorts: Bool, fullTunnel: Bool, alternate: String = "",
             progress: @escaping @MainActor @Sendable (String) -> Void) async throws {
        interactiveHelper.withLock { $0 = nil }
        let args = try arguments(target: target, name: name, port: port, allPorts: allPorts, fullTunnel: fullTunnel, alternate: alternate)
        try Task.checkCancellation()
        let helper = try await prepare(dualStack: !alternate.isEmpty, progress: progress)
        let result = try await execute(helper, args + ["--yes", "--app"], timeout: 600, progress: progress)
        guard result.success, result.ready, result.error == nil else {
            if result.error == "ssh_failed" { interactiveHelper.withLock { $0 = helper } }
            throw Self.failure(result.error ?? "setup_failed")
        }
    }

    static func failure(_ code: String) -> CLI.Failure {
        let message: String
        let hint: String
        switch code {
        case "ssh_failed":
            message = "SSH couldn’t sign in to the gateway."
            hint = "Open Terminal to review the host key or sign in interactively."
        case "routing_required":
            message = "Check your DNS settings."
            hint = "Use one public IP with DNS over HTTPS for global and proxy DNS. Full tunnel skips your blocks."
        case "routing_mismatch":
            message = "This profile uses a different routing mode."
            hint = "Match the saved mode under Advanced. Full tunnel skips your blocks."
        case "no_ipv4_route", "no_ipv6_route":
            let family = code == "no_ipv4_route" ? "IPv4" : "IPv6"
            message = "Profile saved. No \(family) route."
            hint = "Switch to a network with \(family) and test the saved profile."
        case "no_default_route":
            message = "Profile saved. No network route."
            hint = "Reconnect to your network and test the saved profile."
        case "probe_failed":
            message = "The profile was saved, but the connection test failed."
            hint = "Check the gateway port in the VPS firewall, then test the profile in Celare."
        case "admin_required":
            message = "The Mac core needs administrator approval."
            hint = "Try again and approve the macOS prompt."
        case "pairing_expired":
            message = "A pairing certificate has expired."
            hint = "Check the clocks on the Mac and gateway. If they’re correct, plan a replacement on both machines. Setup can’t renew certificates."
        case "profile_taken":
            message = "This profile name is in use."
            hint = "For this VPS, match the original IPs, Gateway port and Access. Use a new name for a different VPS."
        case "service_outdated":
            message = "Celare’s background service needs an update."
            hint = "When a brief interruption is safe, click Update in the Celare menu, then try again."
        case "config_invalid":
            message = "Celare couldn’t use the current configuration."
            hint = "Review your profiles and routing settings in Celare."
        case "gateway_failed":
            message = "The gateway couldn’t be installed."
            hint = "Check the VPS requirements and root SSH access, then try again."
        default:
            return CLI.Failure(code: "setup_failed", message: "Continuity couldn’t finish setup.",
                               hint: "Check your gateway and Celare settings, then try again.")
        }
        return CLI.Failure(code: code, message: message, hint: hint)
    }

    private struct Output {
        var success = false
        var version: String?
        var ready = false
        var error: String?
        var stage = 0

        mutating func consume(_ line: String) -> String? {
            ready = line == "[ready]"
            if let match = line.wholeMatch(of: /continuity ([v0-9.]+)(?: \([A-Za-z0-9._-]+\))?/) {
                version = String(match.1)
            } else if let match = line.wholeMatch(of: /\[error:([a-z][a-z0-9_]{0,31})\]/) {
                error = String(match.1)
            } else if stage < 4, line == "[\(stage + 1)/4]" || line.hasPrefix("[\(stage + 1)/4] ") {
                stage += 1
                return ["Preparing this Mac…", "Setting up the gateway…",
                        "Verifying the gateway and saving the profile…", "Testing the new profile…"][stage - 1]
            }
            return nil
        }
    }

    @concurrent
    private func execute(_ executable: URL, _ args: [String], timeout: Int,
                         progress: @escaping @MainActor @Sendable (String) -> Void = { _ in }) async throws -> Output {
        try Task.checkCancellation()
        let process = Process()
        process.executableURL = executable
        process.arguments = args
        process.standardInput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        let isBrew = executable.lastPathComponent == "brew"
        var keys = ["HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_CTYPE"]
        if !isBrew { keys.append("SSH_AUTH_SOCK") }
        var environment = ProcessInfo.processInfo.environment.filter { keys.contains($0.key) }
        environment["PATH"] = path(for: executable)
        if isBrew { environment["NONINTERACTIVE"] = "1" }
        process.environment = environment
        let pipe = Pipe()
        process.standardOutput = isBrew ? FileHandle.nullDevice : pipe
        let fd = pipe.fileHandleForReading.fileDescriptor
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw Self.failure("setup_failed") }
        do { try process.run() } catch { throw Self.failure("setup_failed") }

        // Never wait for EOF from an inherited descriptor. Drain the pipe in
        // bounded chunks so a noisy child cannot block on a full pipe.
        let deadline = ContinuousClock.now + .seconds(timeout)
        var output = Output()
        var buffer = [UInt8](repeating: 0, count: 8192)
        var line = [UInt8]()
        do {
            while true {
                try Task.checkCancellation()
                guard ContinuousClock.now < deadline else {
                    throw CLI.Failure(code: "setup_timeout", message: "Continuity setup timed out.",
                                      hint: "Check the gateway before trying again.")
                }
                let running = process.isRunning
                let count = isBrew ? 0 : Darwin.read(fd, &buffer, buffer.count)
                if count > 0 {
                    for byte in buffer.prefix(count) {
                        if byte == 10 {
                            let message = line.count <= 512 ? String(decoding: line, as: UTF8.self) : ""
                            if let text = output.consume(message) {
                                await progress(text)
                            }
                            line.removeAll(keepingCapacity: true)
                        } else if line.count <= 512 {
                            line.append(byte)
                        }
                    }
                } else if count < 0 && errno != EAGAIN && errno != EINTR {
                    throw Self.failure("setup_failed")
                } else if !running {
                    break
                } else {
                    try await Task.sleep(for: .milliseconds(40))
                }
            }
        } catch {
            if process.isRunning {
                process.terminate()
                DispatchQueue.global().asyncAfter(deadline: .now() + 2) {
                    if process.isRunning { kill(process.processIdentifier, SIGKILL) }
                }
            }
            throw error
        }
        try Task.checkCancellation()
        output.success = line.isEmpty && process.terminationReason == .exit && process.terminationStatus == 0
        return output
    }

    // Only the explicit Terminal action uses a shell. Quote every token,
    // including application paths with spaces or apostrophes. Leave both
    // confirmations and host-key verification to the interactive helper.
    func terminalCommand(target: String, name: String, port: Int, allPorts: Bool, fullTunnel: Bool, alternate: String = "") throws -> String {
        let args = try arguments(target: target, name: name, port: port, allPorts: allPorts, fullTunnel: fullTunnel, alternate: alternate)
        guard let helper = interactiveHelper.withLock({ $0 }), executables("continuity").contains(helper) else {
            throw Self.failure("setup_failed")
        }
        let tokens = ["/usr/bin/env", "-u", "CELARE_CONFIG_DIR", "-u", "CELARE_SOCKET", "-u", "CELARE_CLI",
                      "PATH=" + path(for: helper), helper.path] + args
        return tokens.map { "'" + $0.replacingOccurrences(of: "'", with: "'\\''") + "'" }.joined(separator: " ")
    }

    func openTerminal(target: String, name: String, port: Int, allPorts: Bool, fullTunnel: Bool, alternate: String = "") throws {
        let command = try terminalCommand(target: target, name: name, port: port, allPorts: allPorts, fullTunnel: fullTunnel, alternate: alternate)
        let fm = FileManager.default
        let directory = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let script = directory.appendingPathComponent("Continuity.command")
        do {
            try fm.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            let body = "#!/bin/sh\n/bin/rm -f \"$0\"\n/bin/rmdir \"${0%/*}\"\nexec " + command + "\n"
            try Data(body.utf8).write(to: script, options: .withoutOverwriting)
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)
            let open = Process()
            open.executableURL = URL(fileURLWithPath: "/usr/bin/open")
            open.arguments = ["-a", "/System/Applications/Utilities/Terminal.app", script.path]
            open.standardOutput = FileHandle.nullDevice
            open.standardError = FileHandle.nullDevice
            try open.run()
            open.waitUntilExit()
            guard open.terminationStatus == 0 else { throw Self.failure("setup_failed") }
            DispatchQueue.global().asyncAfter(deadline: .now() + 120) {
                try? FileManager.default.removeItem(at: directory)
            }
        } catch {
            try? fm.removeItem(at: directory)
            throw CLI.Failure(code: "terminal_failed", message: "Couldn’t open Terminal.", hint: "Open Terminal and run continuity setup.")
        }
    }
}
