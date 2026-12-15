import Foundation

/// Only aggregate counts and the report timestamp enter the menu.
struct ContinuityHistory: Decodable, Sendable, Hashable {
    struct TCP: Decodable, Sendable, Hashable {
        let flows, failed, stalls: UInt64
        let retries: UInt64?
    }

    struct UDP: Decodable, Sendable, Hashable {
        let attempts, established, stalls: UInt64
        let recovered, retryFlows, retrySent, retryRequested, retryReceived: UInt64?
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
        }
        if udp.attempts > 0 {
            lines.append("UDP · \(udp.established) of \(udp.attempts) established · \(count(udp.stalls, "stall"))")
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
