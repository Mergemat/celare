import Foundation

/// Reports only contain local observation times and recognized events.
struct LocalWarning: Decodable, Sendable, Hashable {
    let time: Date
    let code: Code

    enum Code: String, Decodable, Sendable {
        case tunMissing = "tun_missing"
        case tunDown = "tun_down"
        case routesMissing = "routes_missing"
        case dnsChanged = "dns_changed"
        case captureCleared = "capture_cleared"
        case reconnecting
        case restarted = "session_restarted"
        case uplinkMissing = "uplink_missing"
        case uplinkReturned = "uplink_returned"
        case retriesEnded = "retries_ended"

        var message: String {
            switch self {
            case .tunMissing: "VPN interface missing"
            case .tunDown: "VPN interface down"
            case .routesMissing: "VPN routes missing"
            case .dnsChanged: "VPN DNS changed"
            case .captureCleared: "Network settings restored"
            case .reconnecting: "Reconnecting"
            case .restarted: "Tunnel restarted"
            case .uplinkMissing: "Network route unavailable"
            case .uplinkReturned: "Network route restored"
            case .retriesEnded: "Retries ended"
            }
        }

        var captureWarning: String? {
            switch self {
            case .tunMissing, .tunDown, .routesMissing, .dnsChanged: message
            default: nil
            }
        }
    }

    /// A newer service may add an event an older app cannot display.
    struct Row: Decodable {
        let event: LocalWarning?

        init(from decoder: Decoder) {
            event = try? LocalWarning(from: decoder)
        }
    }

    var menuLine: String {
        time.formatted(date: .omitted, time: .standard) + " · " + code.message
    }

    static func report(_ items: [LocalWarning]) -> String {
        items.suffix(8).map { $0.time.ISO8601Format() + " " + $0.code.message }.joined(separator: "\n")
    }
}
