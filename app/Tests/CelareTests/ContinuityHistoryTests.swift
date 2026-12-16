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

    @Test func parallelReadsAndSpeedChecksOverlap() throws {
        func rows(_ fields: String) throws -> [String] {
            let tunnel = try status("""
            {"tcp":{"flows":1,"failed":0,"stalls":0,\(fields)},"udp":{"attempts":0,"established":0,"stalls":0}}
            """)
            return try #require(tunnel.system?.continuity?.menuLines)
        }

        let both = try rows(#""frameHedges":3,"hedgeWins":2,"speedChecks":2,"speedWins":1,"host":"private""#)
        #expect(both == [
            "Completed flows · all profiles · last 10 min", "TCP · 0 of 1 failed · 0 stalls",
            "TCP parallel reads · 3 attempted · 2 took over",
            "TCP speed checks · 2 attempted · 1 chose a faster transport",
            "A speed check can also count as a parallel read.",
        ])
        let receiptOnly = try rows(#""speedChecks":2"#)
        #expect(receiptOnly.count == 3)
        #expect(receiptOnly.last == "TCP speed checks · 2 attempted")
        let recovery = try rows(#""frameHedges":1,"hedgeWins":1"#)
        #expect(recovery.count == 3)
        #expect(recovery.last == "TCP parallel reads · 1 attempted · 1 took over")
        let original = try rows(#""frameHedges":1"#)
        #expect(original.last == "TCP parallel reads · 1 attempted")
        let none = try rows(#""frameHedges":0,"hedgeWins":0,"speedChecks":0,"speedWins":0"#)
        #expect(none.count == 2)
    }

    @Test func udpQueueAndTransportTimingAreSeparate() throws {
        func rows(_ fields: String) throws -> [String] {
            let tunnel = try status("""
            {"tcp":{"flows":0,"failed":0,"stalls":0},"udp":{"attempts":2,"established":2,"stalls":0,\(fields)}}
            """)
            return try #require(tunnel.system?.continuity?.menuLines)
        }

        let fast = try rows(#""maxQueueWaitMs":99,"maxSendWaitMs":99,"maxQUICSmoothedRTTMs":499"#)
        #expect(fast.count == 2)
        let distant = try rows(#""maxQUICSmoothedRTTMs":500"#)
        #expect(distant.last == "Gateway · max smoothed QUIC RTT 500 ms")
        let queued = try rows(#""maxQueueWaitMs":100,"maxSendWaitMs":5,"maxQUICSmoothedRTTMs":0"#)
        #expect(queued.last == "UDP max wait · queue 100 ms · transport send 5 ms")
        let slow = try rows(#""maxQueueWaitMs":4,"maxSendWaitMs":210,"slowSends":1"#)
        #expect(slow.contains("UDP max wait · queue 4 ms · transport send 210 ms"))
        #expect(slow.last == "UDP · 1 send ≥100 ms")
        let buffered = try rows(#""ingressDropped":2,"ingressPending":3,"maxQueueWaitMs":18,"maxSendWaitMs":7,"maxQUICSmoothedRTTMs":230"#)
        #expect(buffered.contains("UDP · 2 receive buffer drops · 3 unread at shutdown"))
        #expect(buffered.contains("UDP max wait · queue 18 ms · transport send 7 ms"))
        #expect(buffered.last == "Gateway · max smoothed QUIC RTT 230 ms")
    }

    @Test func badDiagnosticsDoNotBreakStatus() throws {
        let old = SystemInfo(interface: "en0", tun: "utun7")
        let legacy = Data(#"{"interface":"en0","tun":"utun7"}"#.utf8)
        #expect(try JSONDecoder.celare.decode(SystemInfo.self, from: legacy) == old)
        for invalid in [
            "null", "{}", "false", #""private""#,
            #"{"tcp":{"flows":-2,"failed":1,"stalls":1},"udp":{"attempts":1,"established":1,"stalls":0}}"#,
            #"{"tcp":{"flows":2,"failed":0,"stalls":1,"frameHedges":-1},"udp":{"attempts":0,"established":0,"stalls":0}}"#,
            #"{"tcp":{"flows":2,"failed":0,"stalls":1,"speedWins":"private"},"udp":{"attempts":0,"established":0,"stalls":0}}"#,
            #"{"tcp":{"flows":2,"failed":1,"stalls":1},"udp":{"attempts":1,"established":1,"stalls":0,"maxQueueWaitMs":-1}}"#,
            #"{"tcp":{"flows":2,"failed":1,"stalls":1},"udp":{"attempts":1,"established":1,"stalls":0,"maxQUICSmoothedRTTMs":"private"}}"#,
            #"{"tcp":{"flows":2,"failed":1,"stalls":1},"udp":{"attempts":1,"established":1,"stalls":0,"retrySent":"private"}}"#,
            #"{"tcp":{"flows":2,"failed":1,"stalls":1},"udp":{"attempts":1,"established":1,"stalls":0},"lastReport":"private"}"#,
        ] {
            #expect(try status(invalid).system == old)
        }
    }
}
