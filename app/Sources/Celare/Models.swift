import Foundation

struct Endpoint: Decodable, Sendable, Hashable {
    let node: String
    var fullTunnel: Bool?
}

struct Change: Decodable, Sendable, Identifiable, Hashable {
    let id: String
    let action: String
    let state: String
    let from: Endpoint?
    let to: Endpoint?
    let createdAt: Date?
    let deadline: Date?
    let reason: String?
}

/// A failed move can leave traffic stalled even when VPN capture is intact.
enum UplinkWarning: String, Decodable, Sendable {
    case uncertain = "uplink_uncertain"
    case rejected = "uplink_rejected"
    case unavailable = "uplink_unavailable"

    var title: String {
        switch self {
        case .uncertain: "Reconnect needed"
        case .rejected: "Network change failed"
        case .unavailable: "Waiting for network"
        }
    }

    var hint: String {
        switch self {
        case .uncertain: "Network change unconfirmed. Disconnect and reconnect this profile."
        case .rejected: "Check your network. Celare will retry."
        case .unavailable: "Check your Wi-Fi or network connection."
        }
    }
}

struct SystemInfo: Decodable, Sendable, Hashable {
    let interface: String?
    let tun: String?
    let continuity: ContinuityHistory?
    let captureWarning: String?
    let uplinkWarning: UplinkWarning?
    let recentWarnings: [LocalWarning]

    init(interface: String?, tun: String?, continuity: ContinuityHistory? = nil, captureWarning: String? = nil) {
        self.interface = interface
        self.tun = tun
        self.continuity = continuity
        self.captureWarning = captureWarning
        self.uplinkWarning = nil
        self.recentWarnings = []
    }

    private enum CodingKeys: CodingKey { case interface, tun, continuity, captureWarning, uplinkWarning, recentWarnings }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        interface = try values.decodeIfPresent(String.self, forKey: .interface)
        tun = try values.decodeIfPresent(String.self, forKey: .tun)
        // Optional diagnostics must never prevent the tunnel status from loading.
        continuity = try? values.decode(ContinuityHistory.self, forKey: .continuity)
        captureWarning = try? values.decode(String.self, forKey: .captureWarning)
        uplinkWarning = try? values.decode(UplinkWarning.self, forKey: .uplinkWarning)
        recentWarnings = (try? values.decode([LocalWarning.Row].self, forKey: .recentWarnings))?
            .suffix(8).compactMap(\.event) ?? []
    }
}

struct Tunnel: Decodable, Sendable, Hashable {
    let state: String
    let node: String?
    let since: Date
    let pending: Change?
    let version: String?
    let lastNode: String?
    let system: SystemInfo?
    var fullTunnel: Bool?
    var recovering: Bool?

    /// A damaged session still owns routes and must remain disconnectable.
    var hasSession: Bool { state == "up" && recovering != true }
    var captureWarning: String? {
        guard hasSession else { return nil }
        return system?.captureWarning.flatMap(LocalWarning.Code.init(rawValue:))?.captureWarning
    }
    var uplinkWarning: UplinkWarning? {
        guard hasSession, captureWarning == nil else { return nil }
        return system?.uplinkWarning
    }
    var warning: String? { captureWarning ?? uplinkWarning?.title }
    var isUp: Bool { hasSession && warning == nil }
    var isRecovering: Bool { recovering == true }
}

struct NodeView: Decodable, Sendable, Identifiable, Hashable {
    let name: String
    let source: String
    let `protocol`: String
    let address: String
    let port: Int
    let transport: String?
    let security: String?
    /// Only locally opted-in Continuity nodes set this flag.
    var fullTunnel: Bool?
    /// Earlier of the device and gateway certificate deadlines.
    var continuityExpiresAt: Date?
    var continuityAlternate: String?
    var flowSettings: FlowSettings?

    var id: String { name }

    var supportsSessionChoice: Bool {
        `protocol` == "continuity" && source == "config" && transport != "flow"
    }

    var usesSession: Bool { supportsSessionChoice && transport == "session" }

    static let fullTunnelHelp = "Full tunnel skips all global rules, including blocks and direct routes. DNS goes through the tunnel."
}

struct TestResult: Decodable, Sendable, Hashable {
    let node: String
    let ok: Bool
    let latencyMs: Int?
    let error: String?
    var timedOut: Bool? = nil
    var reason: String? = nil

    var label: String {
        if ok { return latencyMs.map { "\($0) ms" } ?? "Replied" }
        if timedOut == true { return "Timed out" }
        switch reason {
        case "no_ipv4_route": return "No IPv4"
        case "no_ipv6_route": return "No IPv6"
        case "no_default_route": return "No route"
        default: return "Failed"
        }
    }
}

struct Empty: Decodable, Sendable {}

struct Usage: Decodable, Sendable, Hashable {
    let uploadBytes: Int64
    let downloadBytes: Int64
    let totalBytes: Int64
    /// Unix time; 0 means it never expires.
    let expire: Int64

    var usedBytes: Int64 { uploadBytes + downloadBytes }
    var expiresAt: Date? { expire > 0 ? Date(timeIntervalSince1970: TimeInterval(expire)) : nil }
}

struct Subscription: Decodable, Sendable, Identifiable, Hashable {
    let name: String
    let nodes: Int
    let updatedAt: Date?
    let usage: Usage?

    var id: String { name }
}

extension NodeView {
    func pairingWarning(now: Date) -> (label: String, help: String)? {
        guard `protocol` == "continuity", source == "config", let end = continuityExpiresAt else { return nil }
        let left = end.timeIntervalSince(now)
        guard left <= 7 * 86400 else { return nil }
        let days = left < 86400 ? "<1d" : "\(Int(left / 86400))d"
        let label = left <= 0 ? "Expired" : "Expires in \(days)"
        let date = end.formatted(.iso8601.year().month().day().time(includingFractionalSeconds: false).dateTimeSeparator(.space))
        let verb = left <= 0 ? "expired" : "expires"
        return (label, "Pairing \(verb) at \(date) UTC. Replace the pairing on the Mac and gateway before reconnecting.")
    }

    /// The subscription this node came from, nil for nodes added by link.
    var subscription: String? {
        guard source.hasPrefix("subscription:") else { return nil }
        return String(source.dropFirst("subscription:".count))
    }

    /// "main/Tokyo" → "Tokyo", for rows already under their subscription.
    var shortName: String {
        guard let sub = subscription, name.hasPrefix(sub + "/") else { return name }
        return String(name.dropFirst(sub.count + 1))
    }

    /// "Trojan · TCP · TLS", the way people write them.
    var summary: String {
        [Names.protocol(`protocol`), transport.flatMap(Names.transport), security.flatMap(Names.security)]
            .compactMap { $0 }.joined(separator: " · ")
    }
}

/// Display names for the protocol vocabulary the CLI prints in lowercase.
enum Names {
    static func `protocol`(_ p: String) -> String {
        switch p {
        case "vless": "VLESS"
        case "vmess": "VMess"
        case "trojan": "Trojan"
        case "shadowsocks", "ss": "Shadowsocks"
        case "hysteria2", "hy2": "Hysteria2"
        case "localsocks": "Local SOCKS5"
        case "continuity": "Continuity"
        case "masque": "MASQUE"
        case "wireguard": "WireGuard"
        default: p
        }
    }

    static func transport(_ t: String) -> String? {
        switch t {
        case "", "tcp", "raw", "masque": nil
        case "ws": "WebSocket"
        case "grpc": "gRPC"
        case "xhttp", "splithttp": "XHTTP"
        case "httpupgrade": "HTTPUpgrade"
        case "kcp", "mkcp": "mKCP"
        case "quic": "QUIC"
        case "session": "Session"
        case "flow": "Flow"
        default: t
        }
    }

    static func security(_ s: String) -> String? {
        switch s {
        case "", "none": nil
        case "tls": "TLS"
        case "reality": "REALITY"
        default: s
        }
    }
}
