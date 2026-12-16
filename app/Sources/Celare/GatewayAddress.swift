import Foundation
import Network

/// An optional second address must be a public IP directly on this VPS.
/// The gateway verifies local assignment before installation.
enum GatewayAddress: Equatable {
    case v4(IPv4Address)
    case v6(IPv6Address)

    var isIPv6: Bool {
        if case .v6 = self { return true }
        return false
    }

    init?(target: String) {
        let host = target.components(separatedBy: "@").last ?? ""
        if host.hasPrefix("["), host.hasSuffix("]"), host.contains(":") {
            self.init(String(host.dropFirst().dropLast()))
        } else {
            self.init(host)
        }
    }

    init?(_ text: String) {
        guard text.wholeMatch(of: /[0-9a-fA-F:.]{2,45}/) != nil else { return nil }
        if let ip = IPv4Address(text) {
            let raw = Array(ip.rawValue)
            guard raw.map(String.init).joined(separator: ".") == text else { return nil }
            // Match the helper's public unicast policy for new dual pairings.
            switch (raw[0], raw[1], raw[2]) {
            case (0, _, _), (10, _, _), (100, 64...127, _), (127, _, _),
                 (169, 254, _), (172, 16...31, _), (192, 0, 0), (192, 88, 99),
                 (192, 168, _), (198, 18...19, _), (224...255, _, _):
                return nil
            default:
                self = .v4(ip)
            }
        } else if let ip = IPv6Address(text) {
            let raw = Array(ip.rawValue)
            guard raw[0] & 0xe0 == 0x20 else { return nil }
            switch (raw[0], raw[1], raw[2]) {
            case (0x20, 0x01, 0...1), (0x20, 0x02, _):
                return nil
            default:
                self = .v6(ip)
            }
        } else {
            return nil
        }
    }
}
