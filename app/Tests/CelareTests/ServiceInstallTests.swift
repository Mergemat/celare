import Foundation
import Testing
@testable import Celare

struct ServiceInstallTests {
    @Test func serviceInstallTreatsThePathAsOneArgument() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("Celare ‘test’ \"Mac's\" $HOME \(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let cli = CLI(binary: directory.appendingPathComponent("test-celare"))
        try Data("#!/bin/sh\nprintf '%s\\n' \"$@\"\n".utf8).write(to: cli.binary)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: cli.binary.path)

        // Exercise the real script with a harmless local binary, with elevation removed.
        var arguments = cli.installerArguments
        try #require(arguments == ["-e", CLI.installer, cli.binary.path, String(getuid())])
        try #require(!arguments[1].contains(cli.binary.path))
        arguments[1] = arguments[1].replacingOccurrences(of: " with administrator privileges", with: "")
        try #require(!arguments[1].contains("administrator"))
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = arguments
        let output = Pipe()
        process.standardOutput = output
        try process.run()
        let result = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        #expect(process.terminationStatus == 0)
        #expect(result.split(whereSeparator: \.isNewline).map(String.init) == ["service", "install", "--uid", String(getuid()), "--json"])
    }
}
