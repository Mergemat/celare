import AppKit
import Foundation

/// The app drives the bundled `celare` binary with `--json`, exactly as an
/// agent does, so it can never do something the CLI can't.
struct CLI: Sendable {
    let binary: URL

    static func locate() -> CLI {
        if let path = ProcessInfo.processInfo.environment["CELARE_CLI"] {
            return CLI(binary: URL(fileURLWithPath: path))
        }
        if let bundled = Bundle.main.url(forResource: "celare", withExtension: nil) {
            return CLI(binary: bundled)
        }
        for path in ["/opt/homebrew/bin/celare", "/usr/local/bin/celare"] where FileManager.default.isExecutableFile(atPath: path) {
            return CLI(binary: URL(fileURLWithPath: path))
        }
        return CLI(binary: URL(fileURLWithPath: "/usr/local/bin/celare"))
    }

    struct Failure: Error, Decodable, Sendable, Equatable {
        let code: String
        let message: String
        let hint: String?
    }

    private struct Envelope<T: Decodable>: Decodable {
        let data: T?
        let error: Failure?
    }

    // A helper can take seconds or wait for a user decision. Reading its
    // pipe on Swift's cooperative executor can starve the task that needs
    // to cancel it. Keep status and control work independent of ping probes.
    private static let commands: OperationQueue = {
        let queue = OperationQueue()
        queue.name = "sh.celare.commands"
        queue.qualityOfService = .userInitiated
        return queue
    }()

    static func waitForCommand<T: Sendable>(_ operation: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            commands.addOperation {
                continuation.resume(with: Result { try operation() })
            }
        }
    }

    func run<T: Decodable & Sendable>(_ args: [String], as: T.Type = T.self) async throws -> T {
        try await Self.waitForCommand { try runSync(args, as: T.self) }
    }

    func runSync<T: Decodable>(_ args: [String], as: T.Type = T.self,
                                started: ((Process) -> Void)? = nil) throws -> T {
        let process = Process()
        process.executableURL = binary
        var arguments = args
        arguments.insert("--json", at: arguments.firstIndex(of: "--") ?? arguments.endIndex)
        process.arguments = arguments
        let out = Pipe()
        process.standardOutput = out
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            throw Failure(code: "cli_missing", message: "Can't run \(binary.path)", hint: "Reinstall Celare.")
        }
        started?(process)
        let data = out.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let envelope: Envelope<T>
        do {
            envelope = try JSONDecoder.celare.decode(Envelope<T>.self, from: data)
        } catch {
            throw Failure(code: "bad_output", message: "celare \(args.first ?? "") returned something unexpected", hint: nil)
        }
        if let error = envelope.error { throw error }
        guard let value = envelope.data else {
            throw Failure(code: "empty", message: "celare returned no data", hint: nil)
        }
        return value
    }

    // Keep the path out of the script's source. In particular, the app
    // may be under a folder containing quotes or shell metacharacters.
    static let installer = """
    on run argv
        set programPath to quoted form of (item 1 of argv)
        set userID to quoted form of (item 2 of argv)
        do shell script (programPath & " service install --uid " & userID & " --json") with administrator privileges
    end run
    """

    var installerArguments: [String] {
        ["-e", Self.installer, binary.path, String(getuid())]
    }

    func installService() async throws {
        try await Self.waitForCommand {
            let prompt = Process()
            prompt.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            prompt.arguments = installerArguments
            prompt.standardInput = FileHandle.nullDevice
            prompt.standardOutput = FileHandle.nullDevice
            prompt.standardError = FileHandle.nullDevice
            do { try prompt.run() } catch {
                throw Failure(code: "install_failed", message: "Couldn’t open the administrator prompt.", hint: nil)
            }
            prompt.waitUntilExit()
            guard prompt.terminationReason == .exit, prompt.terminationStatus == 0 else {
                throw Failure(code: "install_failed", message: "The service update didn’t finish.",
                              hint: "Try again or run celare service install in Terminal for details.")
            }
        }
    }
}

extension JSONDecoder {
    static let celare: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { decoder in
            let s = try decoder.singleValueContainer().decode(String.self)
            let f = ISO8601DateFormatter()
            f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = f.date(from: s) { return date }
            f.formatOptions = [.withInternetDateTime]
            if let date = f.date(from: s) { return date }
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "bad date \(s)"))
        }
        return d
    }()
}
