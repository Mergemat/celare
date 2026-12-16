import Foundation

/// Only aggregate counts and the report timestamp enter the menu.
struct ContinuityHistory: Decodable, Sendable, Hashable {
    struct TCP: Decodable, Sendable, Hashable {
        let flows, failed, stalls: UInt64
        let retries: UInt64?
        let speedChecks, speedWins, frameHedges, hedgeWins: UInt64?
    }

    struct UDP: Decodable, Sendable, Hashable {
        let attempts, established, stalls: UInt64
        let recovered, retryFlows, retrySent, retryRequested, retryReceived: UInt64?
        let ingressDropped, ingressPending, maxQueueWaitMs, maxSendWaitMs, slowSends: UInt64?
        let maxQUICSmoothedRTTMs: UInt64?
    }

    let tcp: TCP
    let udp: UDP
    let lastReport: Date?
    let incomplete: Bool?

    var menuLines: [String] {
        func count(_ n: UInt64, _ noun: String) -> String {
            "\(n) \(noun)" + (n == 1 ? "" : "s")
        }

        var lines = ["Completed flows · all profiles · last 10 min"]
        if let lastReport {
            lines.append("Last report " + lastReport.formatted(date: .omitted, time: .standard))
        }
        if incomplete == true { lines.append("Partial history") }
        if tcp.flows > 0 {
            lines.append("TCP · \(tcp.failed) of \(tcp.flows) failed · \(count(tcp.stalls, "stall"))")
            if let retries = tcp.retries, retries > 0 {
                lines.append("TCP retries · \(retries)")
            }
            let reads = tcp.frameHedges ?? 0, checks = tcp.speedChecks ?? 0
            if reads > 0 {
                var line = "TCP parallel reads · \(reads) attempted"
                if let wins = tcp.hedgeWins, wins > 0 { line += " · \(wins) took over" }
                lines.append(line)
            }
            if checks > 0 {
                var line = "TCP speed checks · \(checks) attempted"
                if let wins = tcp.speedWins, wins > 0 { line += " · \(wins) chose a faster transport" }
                lines.append(line)
                if reads > 0 { lines.append("A speed check can also count as a parallel read.") }
            }
        }
        if udp.attempts > 0 {
            lines.append("UDP · \(udp.established) of \(udp.attempts) established · \(count(udp.stalls, "stall"))")
            let dropped = udp.ingressDropped ?? 0, pending = udp.ingressPending ?? 0
            let queue = udp.maxQueueWaitMs ?? 0, send = udp.maxSendWaitMs ?? 0
            let slow = udp.slowSends ?? 0, rtt = udp.maxQUICSmoothedRTTMs ?? 0
            if dropped > 0 || pending > 0 {
                lines.append("UDP · \(count(dropped, "receive buffer drop")) · \(pending) unread at shutdown")
            }
            if dropped > 0 || pending > 0 || slow > 0 || queue >= 100 || send >= 100 || rtt >= 500 {
                lines.append("UDP max wait · queue \(queue) ms · transport send \(send) ms")
                if rtt > 0 { lines.append("Gateway · max smoothed QUIC RTT \(rtt) ms") }
                if slow > 0 { lines.append("UDP · \(count(slow, "send")) ≥100 ms") }
            }
            if let recovered = udp.recovered, recovered > 0 {
                lines.append("UDP repair · \(recovered) recovered")
            }
            if let flows = udp.retryFlows, flows > 0 {
                // The service omits zero retry counters.
                lines.append("UDP retry · \(count(flows, "flow")) · \(count(udp.retrySent ?? 0, "repeat")) sent")
                lines.append("Replies · \(udp.retryRequested ?? 0) requested · \(count(udp.retryReceived ?? 0, "repeat")) received")
            }
        }
        return lines
    }
}
