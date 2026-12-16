import Foundation
import Testing
@testable import Celare

struct LocalWarningTests {
    private func status(_ events: String) throws -> Tunnel {
        let value = """
        {"state":"down","node":"private","since":"2026-10-21T00:00:00Z",
         "system":{"recentWarnings":\(events),"interface":"sensitive"}}
        """
        return try JSONDecoder.celare.decode(Tunnel.self, from: Data(value.utf8))
    }

    @Test func shareOnlyTimeAndKnownMessage() throws {
        let result = try status("""
        [{"code":"dns_changed","time":"2026-10-21T00:01:02Z","server":"private"},
         {"code":"192.0.2.12","time":"2026-10-21T00:01:03Z"},
         {"code":"reconnecting","time":"malformed"},null,
         {"code":"capture_cleared","time":"2026-10-21T00:01:04Z"}]
        """)
        let warnings = try #require(result.system?.recentWarnings)
        #expect(warnings.count == 2)
        #expect(warnings.first?.menuLine.contains("VPN DNS changed") == true)
        #expect(LocalWarning.report(warnings) == """
        2026-10-21T00:01:02Z VPN DNS changed
        2026-10-21T00:01:04Z Network settings restored
        """)
    }

    @Test func routeChangesStayDistinctFromTunnelRestarts() throws {
        let result = try status("""
        [{"code":"uplink_missing","time":"2026-10-21T00:01:02Z"},
         {"code":"uplink_returned","time":"2026-10-21T00:01:08Z"}]
        """)
        let events = try #require(result.system?.recentWarnings)
        #expect(events.allSatisfy { $0.code.captureWarning == nil })
        #expect(LocalWarning.report(events) == """
        2026-10-21T00:01:02Z Network route unavailable
        2026-10-21T00:01:08Z Network route restored
        """)
    }

    @Test func optionalDiagnosticsCannotHideStatus() throws {
        for value in ["null", "{}", "[]", #"[{"time":"malformed","code":"reconnecting"}]"#] {
            let result = try status(value)
            #expect(result.state == "down")
            #expect(result.system?.recentWarnings.isEmpty == true)
        }
    }

    @Test func showOnlyLastEightChanges() throws {
        let events = (0..<10).map { index in
            #"{"code":"session_restarted","time":"2026-10-21T00:01:0\#(index)Z"}"#
        }
        let result = try status("[" + events.joined(separator: ",") + "]")
        let history = try #require(result.system?.recentWarnings)
        #expect(history.count == 8)
        #expect(LocalWarning.report(history).hasPrefix("2026-10-21T00:01:02Z Tunnel restarted"))
    }
}
