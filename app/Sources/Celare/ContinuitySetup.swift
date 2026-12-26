import Darwin
import Foundation
import Network
import os

/// The helper owns provisioning, credentials and profile edits. Celare consumes
/// only its fixed app protocol and never connects the new profile automatically.
struct ContinuitySetup: Sendable {
    private let cli: CLI
    private let resources: URL?
    private let interactiveHelper = OSAllocatedUnfairLock(initialState: Optional<URL>.none)

    init(cli: CLI, resources: URL? = Bundle.main.resourceURL) {
        self.cli = cli
        // Bundle.resourceURL may be relative to the app while the CLI URL is absolute.
        self.resources = resources?.absoluteURL
    }

    // Pairing is built into the bundled celare CLI alongside the Linux
    // gateway bundle. Never search PATH or a Homebrew prefix.
    private func bundledHelper() throws -> URL {
        guard let resources, cli.binary.absoluteURL == resources.appendingPathComponent("celare") else {
            throw CLI.Failure(code: "cli_missing", message: "Open the installed Celare app to pair your VPS.", hint: nil)
        }
        let gateways = resources.appendingPathComponent("continuity-gateways.tar.gz")
        guard cli.binary.isFileURL, FileManager.default.isExecutableFile(atPath: cli.binary.path),
              (try? cli.binary.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
              (try? gateways.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true else {
            throw CLI.Failure(code: "helper_missing", message: "Celare’s Continuity gateway bundle is missing.",
                              hint: "Reinstall Celare and try again.")
        }
        return cli.binary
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

    private func arguments(target: String, name: String, port: Int, allPorts: Bool, fullTunnel: Bool, alternate: String = "", update: Bool = false, flow: FlowInput = FlowInput()) throws -> [String] {
        try Self.validate(target: target, name: name, port: port, alternate: flow.original == nil ? alternate : "")
        guard getuid() != 0, geteuid() != 0 else {
            throw CLI.Failure(code: "root", message: "Run Celare as your regular Mac user.", hint: nil)
        }
        if update { return ["continuity", "setup", target, "--name", name, "--upgrade-gateway"] }
        let extra = try flow.arguments(alternate: alternate)
        if let saved = flow.original, let previous = saved.flowSettings {
            guard saved.name == name, saved.transport == "flow", GatewayAddress(flow.gateway) != nil else {
                throw CLI.Failure(code: "invalid_address", message: "Enter the primary gateway IP.", hint: nil)
            }
            try Self.validate(target: flow.gateway, name: name, port: port, alternate: alternate)
            var args = ["continuity", "edit", target, "--name", name]
            if flow.gateway != saved.address { args += ["--address", flow.gateway] }
            if port != saved.port { args += ["--port", String(port)] }
            if alternate != FlowInput.alternate(saved) { args += ["--alternate", alternate.isEmpty ? "none" : alternate] }
            if allPorts != previous.allPorts { args.append("--all-ports=\(allPorts)") }
            if fullTunnel != (saved.fullTunnel == true) { args.append("--full-tunnel=\(fullTunnel)") }
            return args + extra
        }
        var args = ["continuity", "setup", target, "--name", name, "--port", String(port)]
        if !alternate.isEmpty { args += ["--alternate", alternate] }
        if allPorts { args.append("--all-ports") }
        if fullTunnel { args.append("--full-tunnel") }
        return args + extra
    }

    private let systemPath = "/usr/bin:/bin:/usr/sbin:/sbin"

    @discardableResult
    func run(target: String, name: String, port: Int, allPorts: Bool, fullTunnel: Bool, alternate: String = "", update: Bool = false, flow: FlowInput = FlowInput(),
             progress: @escaping @MainActor @Sendable (String) -> Void) async throws -> String? {
        interactiveHelper.withLock { $0 = nil }
        let args = try arguments(target: target, name: name, port: port, allPorts: allPorts, fullTunnel: fullTunnel, alternate: alternate, update: update, flow: flow)
        try Task.checkCancellation()
        let helper = try bundledHelper()
        let result = try await execute(helper, args + ["--yes", "--app"], timeout: 600, progress: progress)
        guard result.success, result.ready, result.error == nil, !update || result.version != nil else {
            if result.error == "ssh_failed" { interactiveHelper.withLock { $0 = helper } }
            if update, result.error == "probe_failed" {
                throw CLI.Failure(code: "probe_failed", message: "Flow didn’t pass the HTTPS test.",
                                  hint: "Check the gateway firewall and internet connection, then try again.")
            }
            throw Self.failure(result.error ?? (update ? "update_interrupted" : "setup_failed"))
        }
        return result.version
    }

    static func failure(_ code: String) -> CLI.Failure {
        let message: String
        let hint: String
        switch code {
        case "ssh_failed":
            message = "SSH couldn’t sign in to the gateway."
            hint = "Open Terminal to review the host key or sign in interactively."
        case "edit_failed":
            message = "Couldn’t verify the new settings."
            hint = "Check the gateway, DNS and port settings, then try again."
        case "local_rollback_failed":
            message = "Couldn’t restore the local profile."
            hint = "Review the saved pairing before reconnecting."
        case "invalid_dns":
            message = "Check the profile DNS."
            hint = "Use https://IP/dns-query with a public IP or clear the field."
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
        case "profile_changed":
            message = "Couldn’t verify this profile."
            hint = "Check the saved gateway address and reopen Update Gateway."
        case "gateway_active":
            message = "This gateway is in use."
            hint = "Switch to another VPN or disconnect, then try again."
        case "newer_gateway":
            message = "The gateway is newer than this app."
            hint = "Update Celare first. The gateway was left unchanged."
        case "unmanaged_gateway":
            message = "Couldn’t match this gateway to the saved pairing."
            hint = "Check the SSH destination. Only services installed by Continuity can be updated here."
        case "rolled_back":
            message = "Update failed. The previous gateway was restored."
            hint = "Check the VPS and the network connection, then try again."
        case "rollback_failed":
            message = "The previous gateway couldn’t be restarted."
            hint = "Check the Continuity service on your VPS before reconnecting."
        case "update_interrupted":
            message = "Couldn’t confirm the gateway version."
            hint = "Check your SSH connection and retry the update."
        case "port_taken":
            message = "This gateway port is already in use."
            hint = "Choose an unused port in Advanced and allow TCP and UDP on the VPS."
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
        let update: Bool
        let edit: Bool
        var version: String?
        var success = false
        var ready = false
        var error: String?
        var stage = 0

        mutating func consume(_ line: String) -> String? {
            ready = line == "[ready]"
            if update, let match = line.wholeMatch(of: /\[version:(dev|[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}):([0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})\]/) {
                version = match.1 == match.2 ? "Flow \(match.2) is up to date" : "Flow \(match.1) → \(match.2)"
                return "Preparing the gateway…"
            }
            if let match = line.wholeMatch(of: /\[error:([a-z][a-z0-9_]{0,31})\]/) {
                error = String(match.1)
            } else if stage < 4, line == "[\(stage + 1)/4]" || line.hasPrefix("[\(stage + 1)/4] ") {
                stage += 1
                if edit {
                    return ["Checking the saved profile…", "Checking the pairing…", "Preparing the changes…", "Testing HTTPS through Flow…"][stage - 1]
                }
                if update {
                    return ["Checking the saved pairing…", "Checking the gateway over SSH…",
                            "Applying the update…", "Testing HTTPS through Flow…"][stage - 1]
                }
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
        let keys = ["HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_CTYPE", "SSH_AUTH_SOCK"]
        var environment = ProcessInfo.processInfo.environment.filter { keys.contains($0.key) }
        environment["PATH"] = systemPath
        process.environment = environment
        let pipe = Pipe()
        process.standardOutput = pipe
        let fd = pipe.fileHandleForReading.fileDescriptor
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw Self.failure("setup_failed") }
        do { try process.run() } catch { throw Self.failure("setup_failed") }

        // Never wait for EOF from an inherited descriptor. Drain the pipe in
        // bounded chunks so a noisy child cannot block on a full pipe.
        let deadline = ContinuousClock.now + .seconds(timeout)
        var output = Output(update: args.contains("--upgrade-gateway"), edit: args.dropFirst().first == "edit")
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
                let count = Darwin.read(fd, &buffer, buffer.count)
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
    func terminalCommand(target: String, name: String, port: Int, allPorts: Bool, fullTunnel: Bool, alternate: String = "", update: Bool = false, flow: FlowInput = FlowInput()) throws -> String {
        let args = try arguments(target: target, name: name, port: port, allPorts: allPorts, fullTunnel: fullTunnel, alternate: alternate, update: update, flow: flow)
        guard let helper = interactiveHelper.withLock({ $0 }), try bundledHelper() == helper else {
            throw Self.failure("setup_failed")
        }
        let tokens = ["/usr/bin/env", "-u", "CELARE_CONFIG_DIR", "-u", "CELARE_SOCKET", "-u", "CELARE_CLI",
                      "PATH=" + systemPath, helper.path] + args
        return tokens.map { "'" + $0.replacingOccurrences(of: "'", with: "'\\''") + "'" }.joined(separator: " ")
    }

    func openTerminal(target: String, name: String, port: Int, allPorts: Bool, fullTunnel: Bool, alternate: String = "", update: Bool = false, flow: FlowInput = FlowInput()) throws {
        let command = try terminalCommand(target: target, name: name, port: port, allPorts: allPorts, fullTunnel: fullTunnel, alternate: alternate, update: update, flow: flow)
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
            throw CLI.Failure(code: "terminal_failed", message: "Couldn’t open Terminal.", hint: "Check that Terminal is available, then try again.")
        }
    }
}
