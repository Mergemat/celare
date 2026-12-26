import Foundation

/// Non-secret fields returned by nodes list for an editable Flow profile.
/// A zero cover port on an older profile means only the gateway knows it.
struct FlowSettings: Decodable, Sendable, Hashable {
    let allPorts: Bool
    let prefer: String
    let cover: String
    let coverPort: Int
    let dns: String
}

struct FlowInput: Equatable, Sendable {
    var original: NodeView?
    var address = ""
    var prefer = ""
    var cover = ""
    var coverPort = "443"
    var dns = ""

    init(editing node: NodeView? = nil) {
        guard let node, let settings = node.flowSettings else { return }
        original = node
        address = node.address
        prefer = settings.prefer
        cover = settings.cover
        coverPort = settings.coverPort > 0 ? String(settings.coverPort) : (cover.isEmpty ? "443" : "")
        dns = settings.dns
    }

    static func alternate(_ node: NodeView) -> String {
        guard let endpoint = node.continuityAlternate, endpoint.hasSuffix(":\(node.port)") else { return "" }
        return String(endpoint.dropLast(String(node.port).count + 1)).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    }

    var domain: String { cover.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
    var resolver: String { dns.trimmingCharacters(in: .whitespacesAndNewlines) }
    var gateway: String { address.trimmingCharacters(in: .whitespacesAndNewlines) }
    var coverChanged: Bool {
        let initial = FlowInput(editing: original)
        return domain != initial.domain || (!domain.isEmpty && coverPort != initial.coverPort)
    }

    // Only send changed values on edits. This preserves the remote port for
    // older profiles that stored the cover domain alone.
    func arguments(alternate: String) throws -> [String] {
        var args = [String]()
        let previous = original?.flowSettings
        let family = alternate.isEmpty ? "" : prefer
        if family != (previous?.prefer ?? "") {
            args += ["--prefer", family.isEmpty ? "auto" : family]
        }
        if coverChanged {
            if domain.isEmpty {
                args += ["--cover", "default"]
            } else {
                guard domain.utf8.count <= 253,
                      domain.wholeMatch(of: /[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+/) != nil,
                      domain.wholeMatch(of: /[0-9.]+/) == nil else {
                    throw CLI.Failure(code: "invalid_cover", message: "Enter a cover domain.", hint: "Use a hostname without a scheme, port or path.")
                }
                guard let port = Int(coverPort), (1...65535).contains(port), String(port) == coverPort else {
                    throw CLI.Failure(code: "invalid_cover_port", message: "Enter a cover port from 1 to 65535.", hint: nil)
                }
                args += ["--cover", "\(domain):\(port)"]
            }
        }
        if resolver != (previous?.dns ?? "") {
            if !resolver.isEmpty {
                guard let url = URLComponents(string: resolver), url.scheme == "https", let host = url.host,
                      url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
                      url.port == nil || url.port == 443, url.percentEncodedPath == "/dns-query",
                      GatewayAddress(target: host) != nil else {
                    throw CLI.Failure(code: "invalid_dns", message: "Enter a public DNS-over-HTTPS resolver.",
                                      hint: "Use https://IP/dns-query or leave the field empty for the default.")
                }
            }
            args += ["--dns", resolver.isEmpty ? "default" : resolver]
        }
        return args
    }
}
