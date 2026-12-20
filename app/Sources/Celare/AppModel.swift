import AppKit
import Foundation
import Observation
import ServiceManagement

/// What the menu shows, in order of what blocks what.
enum Phase: Equatable {
    case loading
    /// The background service isn't installed or isn't answering.
    case needsService
    /// Installed, but there's nothing to connect to yet.
    case needsNodes
    case ready
    /// Something unexpected; the message says what.
    case broken(CLI.Failure)
}

/// Nodes under one heading: a subscription's, or the ones added by link.
struct NodeGroup: Identifiable, Equatable {
    /// The subscription's name; nil for nodes added by link.
    let subscription: String?
    let nodes: [NodeView]

    var id: String { subscription ?? "" }
}

/// Something the user asked to remove, waiting for them to say yes.
enum Removal: Equatable {
    case node(String)
    case subscription(String)
}

@MainActor
@Observable
final class AppModel {
    let cli: CLI

    var tunnel: Tunnel? {
        didSet {
            if tunnel?.node != oldValue?.node || tunnel?.since != oldValue?.since ||
                tunnel?.system?.interface != oldValue?.system?.interface || tunnel?.system?.tun != oldValue?.system?.tun ||
                tunnel?.isUp != true || tunnel?.pending != nil {
                comparison = nil
                trialCandidate = nil
            }
        }
    }
    var nodes: [NodeView] = []
    var subscriptions: [Subscription] = []
    var nodesLoaded = false
    var serviceMissing = false
    var latency: [String: TestResult] = [:]
    var testingNodes: Set<String> = []
    var downloading: String?
    @ObservationIgnored private var comparisonRun: ComparisonRun?
    var comparison: DownloadComparison? {
        didSet {
            if comparison == nil, oldValue != nil, oldValue?.results == nil { comparisonRun?.cancel() }
        }
    }
    var trialCandidate: NodeView?

    /// Picking a row normally switches immediately. During confirmation it
    /// would bypass the rollback timer. During comparison it would end a test.
    var pauseProfileSelection: Bool {
        trialCandidate != nil || (comparison != nil && comparison?.results == nil)
    }
    var downloads: [NodeView: DownloadResult] = [:]
    private var measuredAt: [NodeView: Date] = [:]
    static let staleAfter: TimeInterval = 600
    var busy: String? {
        didSet { if busy != nil { waitingForNode = false } }
    }
    /// The node a connect is in progress for, shown while it runs.
    var connecting: String?
    /// Connect was pressed without a target. The first reply can satisfy it.
    var waitingForNode = false
    /// The last failed action, shown until the next one succeeds.
    var error: CLI.Failure?
    var statusError: CLI.Failure?
    /// What the last action did, shown for a few seconds.
    var notice: String?
    var removal: Removal?
    /// The node picked in the list; Connect connects to it.
    var chosen: String?
    var sortBySpeed = false
    /// The bundled CLI's version; the daemon should match it.
    var appVersion: String?

    private var poller: Task<Void, Never>?
    @ObservationIgnored private var statusRequest = 0
    @ObservationIgnored private var appliedStatusRequest = 0
    private var noticeTask: Task<Void, Never>?

    init(cli: CLI = .locate()) {
        self.cli = cli
    }

    var phase: Phase {
        if serviceMissing { return .needsService }
        if let statusError { return .broken(statusError) }
        guard let tunnel, nodesLoaded else { return .loading }
        // A removed profile can still own a session or a rollback timer.
        if tunnel.hasSession || tunnel.isRecovering || tunnel.pending != nil { return .ready }
        return nodes.isEmpty ? .needsNodes : .ready
    }

    /// A picked or previously used node can reconnect. Automatic choices
    /// must respect global rules, even if only one node is available.
    var connectTarget: String? {
        if let chosen, nodes.contains(where: { $0.name == chosen }) { return chosen }
        if let last = tunnel?.lastNode, nodes.contains(where: { $0.name == last }) { return last }
        if nodes.count == 1 && nodes[0].fullTunnel != true { return nodes[0].name }
        return fastest?.node
    }

    var needsNodeChoice: Bool {
        !nodes.isEmpty && nodes.allSatisfy { $0.fullTunnel == true } && connectTarget == nil
    }

    /// The quickest eligible node that answered the last test.
    var fastest: TestResult? {
        nodes.compactMap { node -> TestResult? in
            guard node.fullTunnel != true, let result = latency[node.name], result.node == node.name, result.ok, result.latencyMs != nil else { return nil }
            return result
        }.min { ($0.latencyMs ?? .max) < ($1.latencyMs ?? .max) }
    }

    /// After the app is updated the running daemon is still the old one
    /// until the service is installed again.
    var serviceOutdated: Bool {
        guard let app = appVersion, let daemon = tunnel?.version else { return false }
        return app != daemon
    }

    // Restarting loses the in-memory rollback timer and reloads the saved rules.
    var serviceUpdateNote: String? {
        guard serviceOutdated, tunnel?.pending == nil else { return nil }
        if tunnel?.hasSession == true || tunnel?.isRecovering == true {
            return "Updating the service interrupts your VPN and reloads saved rules."
        }
        return "The background service is out of date."
    }

    /// Nodes added by link first, then each subscription in config order.
    /// Sorting by speed puts nodes that answered first, quickest on top.
    func groups(matching filter: String = "") -> [NodeGroup] {
        let query = filter.trimmingCharacters(in: .whitespaces)
        var order: [String?] = []
        var members: [String?: [NodeView]] = [:]
        for node in nodes where query.isEmpty || node.name.localizedCaseInsensitiveContains(query) {
            if members[node.subscription] == nil { order.append(node.subscription) }
            members[node.subscription, default: []].append(node)
        }
        order.sort { a, b in a == nil && b != nil }
        return order.map { NodeGroup(subscription: $0, nodes: sortBySpeed ? bySpeed(members[$0]!) : members[$0]!) }
    }

    private func bySpeed(_ nodes: [NodeView]) -> [NodeView] {
        func rank(_ node: NodeView) -> Int {
            guard let r = latency[node.name] else { return .max - 1 }
            return r.ok ? (r.latencyMs ?? .max - 1) : .max
        }
        return nodes.enumerated().sorted { a, b in
            let (ra, rb) = (rank(a.element), rank(b.element))
            return ra != rb ? ra < rb : a.offset < b.offset
        }.map(\.element)
    }

    func subscription(named name: String) -> Subscription? {
        subscriptions.first { $0.name == name }
    }

    func start() {
        guard poller == nil else { return }
        poller = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refreshTunnel()
                try? await Task.sleep(for: .seconds(2))
            }
        }
        Task { await refreshNodes() }
        Task {
            struct V: Decodable, Sendable { let version: String }
            appVersion = try? await cli.run(["version"], as: V.self).version
        }
    }

    func refreshTunnel() async {
        // A slow background poll must not overwrite the status fetched
        // after a trial, Keep, Revert or service update.
        statusRequest += 1
        let request = statusRequest
        let result: Result<Tunnel, CLI.Failure>
        do {
            result = .success(try await cli.run(["status"], as: Tunnel.self))
        } catch let failure as CLI.Failure {
            result = .failure(failure)
        } catch { return }
        guard request > appliedStatusRequest else { return }
        appliedStatusRequest = request
        apply(tunnel: result)
    }

    func apply(tunnel result: Result<Tunnel, CLI.Failure>) {
        switch result {
        case .success(let t):
            (tunnel, serviceMissing, statusError) = (t, false, nil)
        case .failure(let f) where f.code == "daemon_unreachable":
            (tunnel, serviceMissing, statusError) = (nil, true, nil)
        case .failure(let f):
            (tunnel, statusError) = (nil, f)
        }
        if tunnel?.state != "down" || tunnel?.pending != nil || tunnel?.isRecovering == true {
            waitingForNode = false
        }
    }

    @discardableResult
    func refreshNodes() async -> Bool {
        var refreshed = true
        do {
            nodes = try await cli.run(["nodes", "list"], as: [NodeView].self)
        } catch let failure as CLI.Failure where failure.code == "config_missing" {
            nodes = []
        } catch { refreshed = false }
        subscriptions = (try? await cli.run(["subs", "list"], as: [Subscription].self)) ?? []
        let saved = Set(nodes)
        if let comparison, !comparison.nodes.allSatisfy(saved.contains) { self.comparison = nil }
        if let trialCandidate, !saved.contains(trialCandidate) { self.trialCandidate = nil }
        downloads = downloads.filter { saved.contains($0.key) }
        measuredAt = measuredAt.filter { saved.contains($0.key) }
        let measured = Set(measuredAt.keys.map(\.name))
        latency = latency.filter { measured.contains($0.key) }
        nodesLoaded = true
        return refreshed
    }

    /// Loads everything synchronously, for snapshots of the live state.
    func loadSync() {
        do {
            apply(tunnel: .success(try cli.runSync(["status"], as: Tunnel.self)))
        } catch let f as CLI.Failure {
            apply(tunnel: .failure(f))
        } catch {}
        nodes = (try? cli.runSync(["nodes", "list"], as: [NodeView].self)) ?? []
        subscriptions = (try? cli.runSync(["subs", "list"], as: [Subscription].self)) ?? []
        nodesLoaded = true
    }

    func say(_ text: String) {
        notice = text
        noticeTask?.cancel()
        noticeTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(5))
            guard !Task.isCancelled else { return }
            self?.notice = nil
        }
    }

    /// Adds subscription URLs and share links, one per line, creating
    /// config.toml on first use. A subscription can name arbitrary
    /// endpoints, so importing one must not probe its entire contents.
    func add(_ input: String) async -> Bool {
        let links = Links.find(in: input)
        guard !links.isEmpty else {
            if !input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                error = CLI.Failure(code: "bad_link", message: "That isn't a subscription URL or share link",
                                    hint: "Paste an https:// URL from your panel, or a vless://, vmess://, trojan://, ss://, hysteria2://, masque://, wireguard://, localsocks:// or continuity:// link.")
            }
            return false
        }
        busy = "Adding…"
        let before = Set(nodes.map(\.name))
        var failure: CLI.Failure?
        struct Path: Decodable, Sendable { let path: String }
        _ = try? await cli.run(["config", "init"], as: Path.self)
        for link in links {
            do {
                if link.hasPrefix("http://") || link.hasPrefix("https://") {
                    _ = try await cli.run(["subs", "add", "--", subscriptionName(for: link), link], as: Ignored.self)
                } else {
                    _ = try await cli.run(["nodes", "add", "--", link], as: Ignored.self)
                }
                await refreshNodes()
            } catch let f as CLI.Failure {
                failure = f
            } catch {}
        }
        busy = nil
        let added = nodes.map(\.name).filter { !before.contains($0) }
        error = failure
        guard !added.isEmpty else { return failure == nil }
        say(added.count == 1 ? "Added \(added[0])" : "Added \(added.count) nodes")
        return failure == nil
    }

    /// Names a subscription after its host, avoiding names already taken.
    private func subscriptionName(for url: String) -> String {
        let host = URL(string: url)?.host() ?? "sub"
        var base = host.replacingOccurrences(of: ".", with: "-")
        if base.allSatisfy({ $0.isNumber || $0 == "-" }) { base = "sub" }
        let taken = Set(subscriptions.map(\.name) + nodes.compactMap(\.subscription))
        var name = base
        var n = 2
        while taken.contains(name) {
            name = "\(base)-\(n)"
            n += 1
        }
        return name
    }

    /// A manual pick also takes over a pending Connect request.
    func choose(_ node: String) async {
        guard !pauseProfileSelection, busy == nil, tunnel?.pending == nil, nodes.contains(where: { $0.name == node }) else { return }
        chosen = node
        guard waitingForNode || tunnel?.isRecovering == true || (tunnel?.hasSession == true && tunnel?.node != node) else { return }
        await connect(node)
    }

    /// Without a previous choice or a measured result, use the first
    /// successful probe, including one already running in the background.
    func connect(_ node: String? = nil) async {
        guard !pauseProfileSelection, busy == nil, tunnel?.pending == nil, !nodes.isEmpty else { return }
        guard let target = node ?? connectTarget else {
            guard !needsNodeChoice else { return }
            waitingForNode = true
            await testNodes(nodes.filter { $0.fullTunnel != true }.map(\.name))
            return
        }
        chosen = target
        await startConnection(target)
    }

    /// The service owns the rollback timer even after the menu closes.
    /// A trial never opts a profile out of the user's saved routing rules.
    func canTry(_ candidate: NodeView) -> Bool {
        guard phase == .ready, busy == nil, connecting == nil, !serviceOutdated,
              let tunnel, tunnel.isUp, tunnel.pending == nil,
              let current = tunnel.node, current != candidate.name else { return false }
        return candidate.fullTunnel != true && nodes.contains(candidate)
    }

    func prepareTrial(_ candidate: NodeView) {
        guard !pauseProfileSelection, canTry(candidate) else { return }
        comparison = nil
        removal = nil
        trialCandidate = candidate
    }

    func startTrial(_ candidate: NodeView) async {
        guard trialCandidate == candidate else { return }
        trialCandidate = nil
        await tryNode(candidate)
    }

    func tryNode(_ candidate: NodeView) async {
        // The service rechecks the source and the resolved routing mode under its lock.
        guard !pauseProfileSelection, canTry(candidate), let original = tunnel?.node else { return }
        await startConnection(candidate.name, tryingFrom: original)
    }

    private func startConnection(_ target: String, tryingFrom original: String? = nil) async {
        connecting = target
        defer { connecting = nil }
        var args = ["connect", "--probe", "https://www.gstatic.com/generate_204"]
        if let original { args += ["--try-from=\(original)", "--confirm", "60s"] }
        await perform("Connecting…", args + ["--", target])
    }

    func disconnect() async {
        guard busy == nil, tunnel?.pending == nil else { return }
        await perform("Disconnecting…", ["disconnect"])
    }

    func confirm(_ id: String) async {
        guard busy == nil, let change = tunnel?.pending, change.id == id else { return }
        await perform("Keeping…", ["confirm", id])
        if error == nil, change.action == "connect",
           let kept = change.to?.node, tunnel?.pending == nil, tunnel?.node == kept {
            chosen = kept
        }
    }

    func revert(_ id: String) async {
        guard busy == nil, tunnel?.pending?.id == id else { return }
        await perform("Reverting…", ["revert", id])
    }

    /// Probes authenticate on the physical uplink. Opening the menu should
    /// never reveal this device to an inactive server.
    func measureIfStale(now: Date = .now) async {
        guard phase == .ready, connecting == nil, downloading == nil, let tunnel, tunnel.isUp, tunnel.pending == nil,
              let active = nodes.first(where: { $0.name == tunnel.node }) else { return }
        if let last = measuredAt[active], now.timeIntervalSince(last) < Self.staleAfter { return }
        guard busy == nil, testingNodes.insert(active.name).inserted else { return }
        await measure(active, activeOnly: true)
    }

    /// The daemon may be running a different revision of a saved profile.
    func skipsRules(for name: String) -> Bool {
        if let tunnel, tunnel.hasSession, tunnel.node == name {
            return tunnel.fullTunnel == true
        }
        if let pending = tunnel?.pending?.to, pending.node == name {
            return pending.fullTunnel == true
        }
        return nodes.first(where: { $0.name == name })?.fullTunnel == true
    }

    /// Each row owns its pending state. A second request can refresh rows
    /// that have finished without duplicating the probes still in flight.
    func testNodes(_ only: [String]? = nil) async {
        guard busy == nil, !nodes.isEmpty, downloading == nil || waitingForNode else { return }
        let requested = only.map { Set($0) }
        var tests: [Task<Void, Never>] = []
        for node in nodes {
            guard requested?.contains(node.name) != false,
                  testingNodes.insert(node.name).inserted else { continue }
            tests.append(Task { await measure(node) })
        }
        for test in tests { await test.value }
    }

    func comparisonPair(for candidate: NodeView) -> DownloadComparison? {
        guard phase == .ready, busy == nil, connecting == nil, !waitingForNode, !serviceOutdated,
              let tunnel, tunnel.isUp, tunnel.pending == nil,
              let current = nodes.first(where: { $0.name == tunnel.node }),
              current.name != candidate.name, nodes.contains(candidate) else { return nil }
        return DownloadComparison(current: current, candidate: candidate)
    }

    /// Measure two saved profiles without calling connect, confirm or revert.
    /// Drop late results if the session, either profile, or the UI changed.
    func compareDownloads(with candidate: NodeView) async {
        guard !pauseProfileSelection, downloading == nil, testingNodes.isEmpty,
              let pair = comparisonPair(for: candidate) else { return }
        error = nil
        let run = ComparisonRun()
        comparisonRun = run
        downloading = candidate.name
        comparison = pair
        trialCandidate = nil
        defer {
            comparisonRun = nil
            downloading = nil
        }
        do {
            let results = try await cli.compareDownloads(pair, run: run)
            guard comparison?.nodes == pair.nodes,
                  comparisonPair(for: candidate)?.nodes == pair.nodes else {
                comparison = nil
                return
            }
            for (node, result) in zip(pair.nodes, results) { downloads[node] = result }
            comparison?.results = results
        } catch is CancellationError {
            comparison = nil
        } catch {
            guard comparison != nil else { return }
            comparison = nil
            if let failure = error as? CLI.Failure {
                self.error = failure
            } else {
                say("Download comparison failed")
            }
        }
    }

    /// Runs only on request. A failed download must not change the active tunnel.
    func testDownload(_ node: NodeView) async {
        guard downloading == nil, testingNodes.isEmpty, nodes.contains(node) else { return }
        comparison = nil
        downloading = node.name
        defer { downloading = nil }
        do {
            let result = try await cli.downloadTest(node.name)
            guard nodes.contains(node) else { return }
            downloads[node] = result
            say(result.summary)
        } catch let failure as CLI.Failure {
            self.error = failure
        } catch {
            say("Download test failed")
        }
    }

    private func measure(_ node: NodeView, activeOnly: Bool = false) async {
        let result = await cli.testNode(node.name, activeOnly: activeOnly)
        testingNodes.remove(node.name)
        if let result, nodes.contains(node), result.node == node.name {
            measuredAt[node] = .now
            latency[node.name] = result
        }

        guard waitingForNode else { return }
        if let target = fastest?.node {
            await connect(target)
        } else if testingNodes.isEmpty {
            waitingForNode = false
            if nodes.contains(where: { $0.fullTunnel == true }) {
                error = CLI.Failure(code: "no_working_node", message: "No node using global rules answered",
                                    hint: "Full tunnel nodes skip global rules and require manual selection.")
            } else {
                error = CLI.Failure(code: "no_working_node", message: "No node answered",
                                    hint: "Update your subscriptions, or add another node.")
            }
        }
    }

    func updateSubscriptions(_ only: [String] = []) async {
        busy = "Updating…"
        let before = nodes.count
        do {
            _ = try await cli.run(["subs", "update", "--"] + only, as: Ignored.self)
            error = nil
        } catch let failure as CLI.Failure {
            error = failure
        } catch {}
        await refreshNodes()
        busy = nil
        guard error == nil else { return }
        let delta = nodes.count - before
        say(delta == 0 ? "Up to date · \(nodes.count) nodes" : "\(delta > 0 ? "+" : "")\(delta) nodes · \(nodes.count) in all")
    }

    func canSaveTransport(for node: NodeView) -> Bool {
        node.supportsSessionChoice && nodes.contains(node) && phase == .ready
            && busy == nil && connecting == nil && downloading == nil && testingNodes.isEmpty
            && !pauseProfileSelection && tunnel?.pending == nil && !serviceOutdated
    }

    /// Let the CLI verify and save the profile atomically. Saving has no
    /// effect on the current tunnel, even when editing the selected row.
    func saveTransport(for node: NodeView, session: Bool) async {
        guard canSaveTransport(for: node), node.usesSession != session else { return }
        let mode = session ? "session" : "exchange"
        busy = "Checking \(session ? "Session" : "Exchange")…"
        defer { busy = nil }
        do {
            _ = try await cli.run(["nodes", "transport", "--", node.name, mode], as: Ignored.self)
            error = nil
            latency[node.name] = nil
            _ = await refreshNodes()
            say("\(session ? "Session" : "Exchange") saved for the next connection")
        } catch let failure as CLI.Failure {
            error = failure
        } catch {}
    }

    func remove(_ removal: Removal) async {
        self.removal = nil
        busy = "Removing…"
        defer { busy = nil }
        do {
            switch removal {
            case .node(let name):
                _ = try await cli.run(["nodes", "remove", "--", name], as: Ignored.self)
                say("Removed \(name)")
            case .subscription(let name):
                _ = try await cli.run(["subs", "remove", "--", name], as: Ignored.self)
                say("Removed \(name)")
            }
            error = nil
        } catch let failure as CLI.Failure {
            error = failure
        } catch {}
        await refreshNodes()
    }

    func installService() async {
        guard busy == nil, tunnel?.pending == nil else { return }
        busy = "Installing…"
        defer { busy = nil }
        if serviceOutdated {
            // The last menu poll may predate a trial started from Terminal.
            await refreshTunnel()
            guard serviceUpdateNote != nil else { return }
        }
        do {
            try await cli.installService()
            error = nil
        } catch let failure as CLI.Failure {
            error = failure
        } catch {}
        await refreshTunnel()
    }

    func openConfig() async {
        struct Paths: Decodable, Sendable { let config: String }
        struct Path: Decodable, Sendable { let path: String }
        _ = try? await cli.run(["config", "init"], as: Path.self)
        if let paths = try? await cli.run(["config", "path"], as: Paths.self) {
            NSWorkspace.shared.open(URL(fileURLWithPath: paths.config))
        }
    }

    var opensAtLogin: Bool {
        get { SMAppService.mainApp.status == .enabled }
        set {
            do {
                if newValue { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
            } catch {
                self.error = CLI.Failure(code: "login_item", message: "Couldn't change Open at Login",
                                         hint: "Allow Celare in System Settings → General → Login Items.")
            }
        }
    }

    private func perform(_ label: String, _ args: [String]) async {
        busy = label
        defer { busy = nil }
        do {
            _ = try await cli.run(args, as: Ignored.self)
            error = nil
        } catch let failure as CLI.Failure {
            error = failure
        } catch {}
        await refreshTunnel()
    }
}

/// Subscription URLs and share links in pasted text, in order.
enum Links {
    static let schemes = ["https", "http", "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "masque", "wireguard", "localsocks", "continuity"]

    static func find(in text: String) -> [String] {
        var seen = Set<String>()
        return text.split(whereSeparator: \.isWhitespace).map(String.init).filter { token in
            guard let colon = token.range(of: "://"), seen.insert(token).inserted else { return false }
            return schemes.contains(token[..<colon.lowerBound].lowercased()) && token[colon.upperBound...].count > 3
        }
    }

    /// The links on the clipboard, if it holds any. Only on request: macOS
    /// asks the user before an app reads the clipboard by itself.
    static func onClipboard() -> [String] {
        find(in: NSPasteboard.general.string(forType: .string) ?? "")
    }
}

/// Decodes any JSON value and keeps nothing.
struct Ignored: Decodable, Sendable {
    init(from decoder: Decoder) throws {}
}
