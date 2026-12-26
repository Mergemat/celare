import SwiftUI

/// A subscription's name with what the panel reports about it: traffic
/// used, the quota and when it runs out.
struct GroupHeader: View {
    let group: NodeGroup
    let subscription: Subscription?
    let model: AppModel

    var body: some View {
        HStack(spacing: 6) {
            Text(group.subscription ?? "")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(Palette.muted)
                .lineLimit(1)
            Spacer(minLength: 4)
            if let usage = subscription?.usage {
                Text(Self.usage(usage, now: .now))
                    .font(.system(size: 10.5))
                    .foregroundStyle(Self.runningOut(usage, now: .now) ? Color.orange : Palette.muted)
                    .lineLimit(1)
            }
        }
        .padding(.horizontal, 8)
        .padding(.bottom, 2)
        .help(details)
        .contextMenu {
            if let name = group.subscription {
                Button("Update \(name)") { Task { await model.updateSubscriptions([name]) } }
                Divider()
                Button("Remove \(name)…", role: .destructive) { model.removal = .subscription(name) }
            }
        }
    }

    private var details: String {
        guard let sub = subscription else { return "" }
        var lines = ["\(sub.nodes) node\(sub.nodes == 1 ? "" : "s")"]
        if let at = sub.updatedAt {
            lines.append("Updated " + at.formatted(.relative(presentation: .named)))
        }
        if let usage = sub.usage {
            lines.append("↑ \(Self.bytes(usage.uploadBytes))  ↓ \(Self.bytes(usage.downloadBytes))")
            if let end = usage.expiresAt { lines.append("Expires " + end.formatted(date: .abbreviated, time: .omitted)) }
        }
        return lines.joined(separator: "\n")
    }

    /// "7.3 GB used", "7.3 of 50 GB · 12 days left", "expired".
    static func usage(_ u: Usage, now: Date) -> String {
        var parts = [u.totalBytes > 0 ? "\(bytes(u.usedBytes)) of \(bytes(u.totalBytes))" : "\(bytes(u.usedBytes)) used"]
        if let end = u.expiresAt {
            let days = Int((end.timeIntervalSince(now) / 86400).rounded(.up))
            parts.append(end < now ? "expired" : days <= 1 ? "ends today" : "\(days) day\(days == 1 ? "" : "s") left")
        }
        return parts.joined(separator: " · ")
    }

    /// Under a tenth of the quota or under three days left.
    static func runningOut(_ u: Usage, now: Date) -> Bool {
        if u.totalBytes > 0, Double(u.usedBytes) > Double(u.totalBytes) * 0.9 { return true }
        if let end = u.expiresAt, end.timeIntervalSince(now) < 3 * 86400 { return true }
        return false
    }

    static func bytes(_ n: Int64) -> String {
        n.formatted(.byteCount(style: .decimal, spellsOutZero: false))
    }
}

/// A node: click to choose it, and while connected the tunnel follows.
/// The trailing column says how fast it was.
struct NodeRow: View {
    let node: NodeView
    /// The node the hero names.
    let chosen: Bool
    let connected: Bool
    let connecting: Bool
    let testing: Bool
    let result: TestResult?
    /// Its time is the best one measured.
    let fastest: Bool
    let model: AppModel
    let openGateway: (Bool) -> Void

    var body: some View {
        let warning = node.pairingWarning(now: .now)
        Button { Task { await model.choose(node.name) } } label: {
            HStack(spacing: 8) {
                leading.frame(width: 12, height: 12)
                // Under its subscription's heading, so the prefix goes.
                Text(node.shortName).font(.system(size: 13, weight: chosen ? .semibold : .medium)).lineLimit(1)
                    .foregroundStyle(chosen ? Palette.blue : result?.ok == false ? Palette.muted : Palette.ink)
                if node.fullTunnel == true && !chosen {
                    Text("Full tunnel").font(.system(size: 10.5, weight: .medium)).foregroundStyle(Palette.muted).fixedSize()
                }
                Spacer(minLength: 6)
                if let warning, !testing, model.downloading != node.name {
                    Text(warning.label).font(.system(size: 11, weight: .medium)).foregroundStyle(.orange).fixedSize()
                } else {
                    trailing
                }
            }
            // Fixed, so swapping what's on the right never moves a row.
            .frame(maxWidth: .infinity, minHeight: 16, maxHeight: 16, alignment: .leading)
        }
        .buttonStyle(HoverRaiseStyle(radius: 9, horizontal: 8, vertical: 7, selected: chosen))
        .accessibilityAddTraits(chosen ? .isSelected : [])
        .accessibilityHint(node.fullTunnel == true ? NodeView.fullTunnelHelp : "Select this VPN")
        .help(tooltip(pairing: warning?.help))
        .contextMenu {
            Button(chosen && connected ? "Reconnect" : "Connect") { Task { await model.connect(node.name) } }
                .disabled(model.tunnel?.pending != nil)
            if model.canTry(node) {
                Button("Switch for 1 Minute…") { model.prepareTrial(node) }
            }
            if node.source == "config" && node.protocol == "continuity" {
                if node.transport == "flow", node.flowSettings != nil {
                    Button("Edit Flow Settings…") { openGateway(true) }
                        .disabled(model.tunnel?.pending != nil)
                }
                Button("Update Gateway…") { openGateway(false) }
                    .disabled(model.tunnel?.pending != nil)
            }
            if node.supportsSessionChoice {
                Menu("Transport") {
                    Picker("Next connection", selection: Binding(
                        get: { node.usesSession },
                        set: { useSession in Task { await model.saveTransport(for: node, session: useSession) } }
                    )) {
                        Text("Session · One connection").tag(true)
                        Text("Exchange · Automatic").tag(false)
                    }
                    .pickerStyle(.inline)
                }
                .disabled(!model.canSaveTransport(for: node))
            }
            Button("Measure Response Time") { Task { await model.testNodes([node.name]) } }
                .disabled(testing || model.downloading != nil)
            Menu("Test Download via Cloudflare") {
                Button("This Profile (3 MB)") { Task { await model.testDownload(node) } }
                if model.comparisonPair(for: node) != nil {
                    Button("Compare with Current (6 MB)") {
                        Task { await model.compareDownloads(with: node) }
                    }
                }
            }
            .disabled(model.downloading != nil || !model.testingNodes.isEmpty)
            if let download = model.downloads[node] {
                Text(download.lastTest)
            }
            Divider()
            Button("Copy Name") { copy(node.name) }
            Button("Copy Address") { copy("\(node.address):\(node.port)") }
            Divider()
            if let sub = node.subscription {
                Button("Remove Subscription \(sub)…", role: .destructive) { model.removal = .subscription(sub) }
            } else {
                Button("Remove \(node.name)…", role: .destructive) { model.removal = .node(node.name) }
            }
        }
    }

    @ViewBuilder
    private var leading: some View {
        if connecting {
            Spinner().scaleEffect(0.7)
        } else if chosen {
            Image(systemName: connected ? "checkmark.circle.fill" : "checkmark")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(Palette.blue)
                .accessibilityHidden(true)
        } else {
            Color.clear
        }
    }

    /// The protocol is in the tooltip; this column shows response time.
    @ViewBuilder
    private var trailing: some View {
        if model.downloading == node.name && model.comparison == nil {
            Text("Testing…").font(.mono).foregroundStyle(.secondary)
        } else if let result {
            Text(result.label)
                .font(.mono)
                .foregroundStyle(chosen && result.ok ? Palette.blue : fastest ? Palette.ink : Palette.muted)
                // Last time's figure, faded while it's measured again.
                .opacity(testing ? 0.4 : 1)
        } else if testing {
            Spinner().scaleEffect(0.8).frame(height: 12)
        }
    }

    private func tooltip(pairing: String?) -> String {
        var lines = [node.name, node.summary, "\(node.address):\(node.port)"]
        if result?.ok == true {
            lines.append("Time to the first HTTPS response on a new connection")
        }
        if let pairing {
            lines.append(pairing)
            if result?.ok == true, let latency = result?.latencyMs {
                lines.append("Last test · \(latency) ms")
            }
        }
        if let other = node.continuityAlternate { lines.append("Second address · " + other) }
        if node.fullTunnel == true {
            lines.append(NodeView.fullTunnelHelp)
            lines.append("Other nodes keep their saved settings.")
        }
        if let download = model.downloads[node] {
            lines.append(download.lastTest)
            lines.append("Median of successful requests, excluding engine startup")
            if let error = download.samples.compactMap(\.error).first { lines.append(error) }
        }
        if let error = result?.error, result?.ok == false { lines.append("Last test: \(error)") }
        return lines.joined(separator: "\n")
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        model.say("Copied \(text)")
    }
}
