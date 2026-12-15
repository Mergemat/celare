import Foundation
import Testing
@testable import Celare

struct ContinuityHistoryTests {
    private func status(_ history: String) throws -> Tunnel {
        let json = """
        {"state":"down","since":"2026-10-21T00:00:00Z",
         "system":{"interface":"en0","tun":"utun7","continuity":\(history)}}
        """
        return try JSONDecoder.celare.decode(Tunnel.self, from: Data(json.utf8))
    }

    @Test func recentReportsRemainVisibleWhenDisconnected() throws {
        let tunnel = try status("""
        {"lastReport":"2026-10-21T00:01:02.123456Z","incomplete":true,
         "tcp":{"flows":8,"failed":2,"stalls":1,"retries":4,"error":"private"},
         "udp":{"attempts":5,"established":4,"stalls":3,"recovered":2,"retryFlows":2,
                "retrySent":1,"retryRequested":9,"retryReceived":6,"address":"192.0.2.1"},
         "node":"private","token":"private"}
        """)
        #expect(!tunnel.isUp)
        let history = try #require(tunnel.system?.continuity)
        let last = try #require(history.lastReport)
        #expect(history.menuLines == [
            "Completed flows · all profiles · last 10 min",
            "Last report " + last.formatted(date: .omitted, time: .standard),
            "Partial history",
            "TCP · 2 of 8 failed · 1 stall",
            "TCP retries · 4",
            "UDP · 4 of 5 established · 3 stalls",
            "UDP repair · 2 recovered",
            "UDP retry · 2 flows · 1 repeat sent",
            "Replies · 9 requested · 6 repeats received",
        ])
    }

    @Test func omittedCountersAndLegacyReports() throws {
        let older = try status("""
        {"tcp":{"flows":1,"failed":0,"stalls":0},"udp":{"attempts":0,"established":0,"stalls":0}}
        """)
        #expect(older.system?.continuity?.menuLines == [
            "Completed flows · all profiles · last 10 min", "TCP · 0 of 1 failed · 0 stalls",
        ])
        let retry = try status("""
        {"tcp":{"flows":0,"failed":0,"stalls":0},"udp":{"attempts":1,"established":1,"stalls":0,"retryFlows":1}}
        """)
        let rows = try #require(retry.system?.continuity?.menuLines)
        #expect(rows.contains("UDP retry · 1 flow · 0 repeats sent"))
        #expect(rows.contains("Replies · 0 requested · 0 repeats received"))
    }

    @Test func badDiagnosticsDoNotBreakStatus() throws {
        let old = SystemInfo(interface: "en0", tun: "utun7")
        let legacy = Data(#"{"interface":"en0","tun":"utun7"}"#.utf8)
        #expect(try JSONDecoder.celare.decode(SystemInfo.self, from: legacy) == old)
        for invalid in [
            "null", "{}", "false", #""private""#,
            #"{"tcp":{"flows":-2,"failed":1,"stalls":1},"udp":{"attempts":1,"established":1,"stalls":0}}"#,
            #"{"tcp":{"flows":2,"failed":1,"stalls":1},"udp":{"attempts":1,"established":1,"stalls":0,"retrySent":"private"}}"#,
            #"{"tcp":{"flows":2,"failed":1,"stalls":1},"udp":{"attempts":1,"established":1,"stalls":0},"lastReport":"private"}"#,
        ] {
            #expect(try status(invalid).system == old)
        }
    }
}
