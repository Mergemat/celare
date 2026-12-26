import SwiftUI

struct MenuView: View {
    @Bindable var model: AppModel
    /// False for snapshots: don't start polling the daemon.
    var live = true
    var openContinuity: (NodeView?, Bool) -> Void = { _, _ in }
    @ViewState private var adding = false
    @ViewState private var input = ""
    @ViewState private var filter = ""
    @ViewState private var showingRouting = false
    /// The footer icon under the pointer, named in the footer.
    @ViewState private var hint: String?
    @ViewState private var fitter = WindowFitter()
    @FocusState private var fieldFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 5) {
                CelareLogo().frame(width: 26, height: 26)
                Text("celare").font(.system(size: 19, weight: .bold)).tracking(-0.75)
                Spacer(minLength: 8)
                if model.phase == .ready {
                    status.lineLimit(1)
                }
            }
            .padding(.bottom, 15)
            HStack(spacing: 10) {
                hero.frame(maxWidth: .infinity, alignment: .leading)
                if model.phase == .needsNodes || model.phase == .needsService, let agent = Artwork.agent {
                    Image(nsImage: agent).resizable().scaledToFit()
                        .frame(width: 70, height: 65)
                        .accessibilityHidden(true)
                }
            }
            VStack(spacing: 0) { action }.padding(.top, 13)
            if (model.phase == .ready || model.phase == .needsNodes), let note = model.serviceUpdateNote {
                quietNote(note, action: "Update") {
                    Task { await model.installService() }
                }
                .disabled(model.busy != nil)
            }
            if let candidate = model.trialCandidate {
                TrialPrompt(model: model, candidate: candidate)
            } else if let comparison = model.comparison {
                DownloadComparisonView(pair: comparison) { model.comparison = nil }
            }
            if let removal = model.removal {
                RemovalNote(removal: removal, model: model).padding(.top, 10)
            }
            if let error = model.error {
                ErrorNote(failure: error) { model.error = nil }.padding(.top, 10)
            }
            if model.phase == .ready {
                Palette.line.frame(height: 1).padding(.top, 14)
                nodes.padding(.top, 9)
                Palette.line.frame(height: 1).padding(.top, 10)
            }
            footer.padding(.top, 7)
        }
        .padding(.horizontal, 17)
        .padding(.top, 15)
        .padding(.bottom, 10)
        .frame(width: 334)
        .foregroundStyle(Palette.ink)
        .tint(Palette.blue)
        .background(Palette.paper)
        .fixedSize(horizontal: false, vertical: true)
        // Height changes are instant: the window can't animate in step
        // with SwiftUI, so an animated change would show as a flicker.
        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { fitter.fit(height: $0) }
        .background { if live { WindowReader(fitter: fitter) } }
        // Pinned to the top, so a window a pass behind its content shows
        // still space at the bottom rather than everything sliding.
        .frame(maxHeight: live ? .infinity : nil, alignment: .top)
        .onAppear { if live { model.start() } }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
            if live { model.comparison = nil }
        }
        // The window is kept between openings; becoming key is the menu opening.
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { note in
            guard live, let window = fitter.window, note.object as? NSWindow === window else { return }
            Task {
                // Setup can add a profile while Celare is running.
                guard await model.refreshNodes() else { return }
                await model.refreshTunnel()
                await model.measureIfStale()
            }
        }
    }

    // MARK: hero: the chosen node and its state

    private var isUp: Bool { model.tunnel?.isUp == true }

    /// The tunnel's state, under the node's name.
    private var stateLabel: String {
        if model.connecting != nil { return "Connecting…" }
        if model.waitingForNode { return "Waiting for a reply…" }
        if let busy = model.busy, ["Disconnecting…", "Keeping…", "Reverting…"].contains(busy) { return busy }
        if model.tunnel?.isRecovering == true { return "Reconnecting…" }
        if let warning = model.tunnel?.warning { return warning }
        if model.tunnel?.pending != nil { return "Waiting for you" }
        return isUp ? "Connected" : "Not connected"
    }

    private var stateColor: Color {
        if model.connecting != nil || model.tunnel?.pending != nil || model.tunnel?.isRecovering == true
            || model.tunnel?.warning != nil { return .orange }
        return isUp ? Palette.blueDot : Color.secondary.opacity(0.5)
    }

    @ViewBuilder
    private var hero: some View {
        VStack(alignment: .leading, spacing: 3) {
            switch model.phase {
            case .loading:
                Text(" ").font(.system(size: 17, weight: .semibold))
                Text(" ").font(.system(size: 11.5))
            case .needsService:
                title("Set up Celare")
                caption("Allow Celare to manage your VPN and DNS.")
            case .needsNodes:
                title("Add your first VPN")
                caption("Pair a VPS or paste a link.")
            case .broken(let f):
                title("celare can't run")
                caption(f.message + (f.hint.map { ". " + $0 } ?? "")).textSelection(.enabled)
            case .ready:
                // Without its subscription: the list already groups by it.
                let name = shownNode
                let node = model.nodes.first { $0.name == name }
                if let name {
                    HStack(alignment: .firstTextBaseline) {
                        title(node?.shortName ?? name).lineLimit(1).help(name)
                        Spacer(minLength: 5)
                        if model.tunnel?.warning == nil && model.skipsRules(for: name) {
                            routingInfo
                        } else if model.tunnel?.isRecovering != true, model.tunnel?.warning == nil,
                                  let test = model.latency[name], test.ok, let ms = test.latencyMs {
                            Text("\(ms) ms").font(.mono).foregroundStyle(Palette.muted).fixedSize()
                                .accessibilityLabel("\(ms) milliseconds")
                        }
                    }
                } else if model.needsNodeChoice {
                    HStack(alignment: .firstTextBaseline) {
                        title("Choose a profile")
                        Spacer()
                        routingInfo
                    }
                } else if model.nodes.contains(where: { $0.fullTunnel == true }) {
                    title("First node using global rules")
                } else {
                    title("First available node")
                }
                if model.tunnel?.isRecovering == true || model.tunnel?.captureWarning != nil {
                    caption("Traffic may go outside the VPN.")
                } else if let issue = model.tunnel?.uplinkWarning {
                    caption(issue.hint)
                }
            }
        }
    }

    private var routingInfo: some View {
        Button { showingRouting.toggle() } label: {
            HStack(spacing: 4) {
                Text("Rules off").font(.system(size: 11.5, weight: .medium))
                Image(systemName: "info.circle").font(.system(size: 12))
            }
            .foregroundStyle(Palette.blue)
            .fixedSize()
        }
        .buttonStyle(.plain)
        .help(NodeView.fullTunnelHelp)
        .accessibilityLabel("Rules off for this profile")
        .accessibilityHint(NodeView.fullTunnelHelp)
        .popover(isPresented: $showingRouting, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 5) {
                Text("Full tunnel").font(.headline)
                Text(NodeView.fullTunnelHelp)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(width: 224, alignment: .leading)
            .padding(14)
        }
    }

    /// The node the hero names: the one in use, else the one Connect
    /// connects to, if one is known yet.
    private var shownNode: String? {
        if let name = model.connecting { return name }
        if model.tunnel?.hasSession == true, let name = model.tunnel?.node { return name }
        if let tunnel = model.tunnel, tunnel.isRecovering { return tunnel.pending?.to?.node ?? tunnel.lastNode }
        return model.connectTarget
    }

    private var status: some View {
        HStack(spacing: 6) {
            Circle().fill(stateColor).frame(width: 6, height: 6)
            if stateLabel == "Connected", let t = model.tunnel {
                TimelineView(.periodic(from: .now, by: 15)) { context in
                    Text("Connected " + Self.duration(from: t.since, to: context.date))
                }
                .help(t.system?.interface.map { "Leaves through \($0)" } ?? "")
            } else {
                Text(stateLabel)
            }
        }
        .font(.system(size: 12))
        .foregroundStyle(Palette.muted)
    }

    private func title(_ text: String) -> some View {
        Text(text).font(.system(size: 21, weight: .bold)).tracking(-0.55)
    }

    private func caption(_ text: String) -> some View {
        Text(text).font(.system(size: 12)).foregroundStyle(Palette.muted).fixedSize(horizontal: false, vertical: true)
    }

    /// "just now", "for 4 min", "for 2 h 5 min".
    static func duration(from start: Date, to now: Date) -> String {
        let seconds = now.timeIntervalSince(start)
        guard seconds >= 60 else { return "just now" }
        let f = DateComponentsFormatter()
        f.unitsStyle = .short
        f.allowedUnits = seconds >= 86400 ? [.day, .hour] : [.hour, .minute]
        f.maximumUnitCount = 2
        return "for " + (f.string(from: seconds) ?? "")
    }

    // MARK: Connection and setup

    @ViewBuilder
    private var action: some View {
        switch model.phase {
        case .loading, .broken:
            EmptyView()
        case .needsService:
            Button { Task { await model.installService() } } label: { Label("Install background service", systemImage: "lock") }
                .buttonStyle(PrimaryBarStyle())
                .disabled(model.busy != nil)
            continuityButton.padding(.top, 8)
        case .needsNodes:
            continuityButton.padding(.bottom, 12)
            addField(prominent: true)
        case .ready:
            if let pending = model.tunnel?.pending {
                PendingBar(change: pending, model: model)
                    .disabled(model.busy != nil)
            } else {
                connectionButton
            }
        }
    }

    private var connectionButton: some View {
        Group {
            if model.connecting != nil {
                Button {} label: { Spinner(size: .small).tint(Palette.paper).frame(width: 68) }
                    .allowsHitTesting(false)
                    .accessibilityLabel("Connecting")
            } else if model.tunnel?.isRecovering == true {
                Button { Task { await model.disconnect() } } label: { Label("Stop reconnecting", systemImage: "xmark") }
                    .disabled(model.busy != nil)
            } else if model.tunnel?.hasSession == true {
                Button { Task { await model.disconnect() } } label: { Label("Disconnect", systemImage: "power") }
                    .disabled(model.busy != nil)
            } else if model.waitingForNode {
                Button { model.waitingForNode = false } label: { Label("Cancel", systemImage: "xmark") }
            } else {
                Button { Task { await model.connect() } } label: { Label("Connect", systemImage: "power") }
                    .disabled(model.busy != nil || model.needsNodeChoice)
            }
        }
        .buttonStyle(PrimaryBarStyle(height: 37))
    }

    private func showContinuity() {
        filter = ""
        if input.isEmpty { adding = false }
        fitter.window?.orderOut(nil)
        openContinuity(nil, false)
    }

    private var continuityButton: some View {
        Button(action: showContinuity) {
            HStack(spacing: 7) {
                Image(systemName: "server.rack").foregroundStyle(Palette.blue)
                Text("Set up Continuity…")
                Spacer()
                Image(systemName: "arrow.up.right").font(.caption.weight(.semibold)).foregroundStyle(Palette.blue)
            }
        }
        .buttonStyle(RaisedButtonStyle())
        .disabled(model.busy != nil)
    }

    private func addField(prominent: Bool) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 4) {
                if live {
                    TextField("Subscription URL or share link", text: $input)
                        .textFieldStyle(.plain)
                        .font(.mono)
                        .focused($fieldFocused)
                        .onSubmit(submit)
                } else {
                    // ImageRenderer can't draw AppKit's field editor.
                    Text("Subscription URL or share link").font(.mono).foregroundStyle(Palette.muted)
                    Spacer(minLength: 4)
                }
                if input.isEmpty {
                    Button(action: pasteFromClipboard) { Image(systemName: "doc.on.clipboard") }
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                        .help("Paste")
                } else {
                    Button { input = "" } label: { Image(systemName: "xmark.circle.fill") }
                        .buttonStyle(.plain)
                        .foregroundStyle(.tertiary)
                        .help("Clear")
                }
            }
            .padding(.horizontal, 9)
            .frame(height: 32)
            .background(RoundedRectangle(cornerRadius: 8).fill(Palette.paper))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(fieldFocused ? Palette.blue : Palette.line, lineWidth: 1))
            if !input.isEmpty {
                Text(addCaption)
                    .font(.system(size: 11)).foregroundStyle(Palette.muted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if prominent {
                Button(action: submit) { Label(addTitle, systemImage: "plus") }
                    .buttonStyle(PrimaryBarStyle())
                    .disabled(Links.find(in: input).isEmpty || model.busy != nil)
                    .padding(.top, 2)
            } else {
                HStack {
                    Spacer()
                    Button("Cancel") { closeAdding() }
                        .buttonStyle(HoverRaiseStyle()).font(.system(size: 11, weight: .medium))
                    Button(addTitle, action: submit)
                        .buttonStyle(HoverRaiseStyle()).font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(Palette.blueDot)
                        .disabled(Links.find(in: input).isEmpty || model.busy != nil)
                }
                .padding(.horizontal, -8)
            }
        }
    }

    /// Says what Add will do with what's in the field.
    private var addCaption: String {
        let links = Links.find(in: input)
        if links.count > 1 { return "\(links.count) links." }
        if let link = links.first {
            if link.hasPrefix("http") { return "A subscription from \(URL(string: link)?.host() ?? "your panel"). Its nodes stay up to date." }
            let scheme = String(link.prefix { $0 != ":" })
            return "One \(Names.protocol(scheme == "hy2" ? "hysteria2" : scheme)) node."
        }
        return "Paste a complete subscription URL or VPN share link."
    }

    private var addTitle: String {
        let links = Links.find(in: input)
        if links.count > 1 { return "Add \(links.count)" }
        return links.first?.hasPrefix("http") == true ? "Add subscription" : "Add"
    }

    private func pasteFromClipboard() {
        let links = Links.onClipboard()
        guard !links.isEmpty else { return }
        input = links.joined(separator: " ")
    }

    private func openAdding() {
        adding = true
        fieldFocused = true
    }

    private func closeAdding() {
        adding = false
        input = ""
    }

    private func submit() {
        let text = input
        Task {
            if await model.add(text) { closeAdding() }
        }
    }

    private func quietNote(_ text: String, action: String, perform: @escaping () -> Void) -> some View {
        HStack {
            Text(text).font(.system(size: 11)).foregroundStyle(.secondary)
            Spacer(minLength: 4)
            Button(action, action: perform).buttonStyle(HoverRaiseStyle()).font(.system(size: 11, weight: .medium))
                .foregroundStyle(Palette.blueDot)
        }
        .padding(.top, 8)
    }

    // MARK: nodes

    private var nodes: some View {
        VStack(alignment: .leading, spacing: 4) {
            if adding {
                continuityButton.padding(.bottom, 6)
                addField(prominent: false).padding(.bottom, 8)
            }
            if model.nodes.count > 8 { search.padding(.bottom, 2) }
            let groups = model.groups(matching: filter)
            Group {
                if groups.isEmpty {
                    Text("Nothing matches “\(filter)”.").font(.system(size: 11.5)).foregroundStyle(.secondary)
                        .padding(.horizontal, 8).padding(.vertical, 6)
                } else if model.nodes.count > 8 {
                    if live {
                        ScrollView { rows(groups) }.frame(maxHeight: 300)
                    } else {
                        // ImageRenderer draws a ScrollView empty.
                        rows(groups).frame(maxHeight: 300, alignment: .top).clipped()
                    }
                } else {
                    rows(groups)
                }
            }
            // Rows bleed into the margin so their dots line up with the
            // text above; the hover surface still has room around them.
            .padding(.horizontal, -8)
        }
    }

    private var search: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass").font(.system(size: 10.5, weight: .medium)).foregroundStyle(.tertiary)
            if live {
                TextField("Filter \(model.nodes.count) nodes", text: $filter)
                    .textFieldStyle(.plain).font(.system(size: 11.5))
            } else {
                Text("Filter \(model.nodes.count) nodes").font(.system(size: 11.5)).foregroundStyle(Palette.muted)
                Spacer(minLength: 4)
            }
            if !filter.isEmpty {
                Button { filter = "" } label: { Image(systemName: "xmark.circle.fill") }
                    .buttonStyle(.plain).foregroundStyle(.tertiary)
            }
        }
        .padding(.horizontal, 8)
        .frame(height: 24)
        .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.05)))
    }

    /// Nodes added by link come first; each subscription gets
    /// a heading with what its panel reports.
    private func rows(_ groups: [NodeGroup]) -> some View {
        let shown = shownNode
        let fastest = model.fastest?.node
        return VStack(alignment: .leading, spacing: 1) {
            ForEach(groups) { group in
                if group.subscription != nil {
                    GroupHeader(group: group, subscription: group.subscription.flatMap(model.subscription(named:)), model: model)
                        .padding(.top, group == groups.first ? 0 : 8)
                }
                ForEach(group.nodes) { node in
                    NodeRow(node: node,
                            chosen: shown == node.name,
                            connected: isUp,
                            connecting: model.connecting == node.name,
                            testing: model.testingNodes.contains(node.name),
                            result: model.latency[node.name],
                            fastest: fastest == node.name,
                            model: model,
                            openGateway: { edit in
                                fitter.window?.orderOut(nil)
                                openContinuity(node, edit)
                            })
                        .disabled(model.busy != nil || model.connecting != nil || model.pauseProfileSelection)
                }
            }
        }
    }

    // MARK: footer

    private var footer: some View {
        HStack(spacing: 2) {
            if model.phase == .ready {
                footerIcon(adding ? "xmark" : "plus", help: adding ? "Cancel" : "Add nodes") {
                    adding ? closeAdding() : openAdding()
                }
                if !model.subscriptions.isEmpty {
                    footerIcon("arrow.clockwise", help: "Update subscriptions", working: model.busy == "Updating…") {
                        Task { await model.updateSubscriptions() }
                    }
                }
                footerIcon("gauge.with.needle", help: "Measure response times") {
                    Task { await model.testNodes() }
                }
                .disabled(model.downloading != nil)
            }
            Text(hint ?? model.notice ?? "")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .padding(.leading, 6)
                .animation(nil, value: hint)
                .contentTransition(.opacity)
            Spacer(minLength: 4)
            if live {
                Menu {
                    Button("Set up Continuity…", action: showContinuity)
                    Divider()
                    if let warnings = model.tunnel?.system?.recentWarnings, !warnings.isEmpty {
                        Menu("Recent Issues") {
                            Text("All profiles · Last hour")
                            Divider()
                            ForEach(warnings.indices.reversed(), id: \.self) { index in
                                Text(verbatim: warnings[index].menuLine)
                            }
                            Divider()
                            Button("Copy Times and Events") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(LocalWarning.report(warnings), forType: .string)
                                model.say("Copied recent issues")
                            }
                        }
                    }
                    if let history = model.tunnel?.system?.continuity {
                        Menu("Continuity History") {
                            ForEach(history.menuLines, id: \.self) { Text(verbatim: $0) }
                        }
                        Divider()
                    }
                    Button("Open config.toml") { Task { await model.openConfig() } }
                    Button("Copy CLI path") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(model.cli.binary.path, forType: .string)
                        model.say("Copied \(model.cli.binary.path)")
                    }
                    Toggle("Sort by Response Time", isOn: $model.sortBySpeed)
                    Toggle("Open at Login", isOn: $model.opensAtLogin)
                    Divider()
                    Button("Quit celare") {
                        model.comparison = nil
                        NSApplication.shared.terminate(nil)
                    }
                } label: {
                    footerGlyph("ellipsis")
                }
                // A button-styled menu takes the label as drawn, so it
                // matches the icons beside it instead of AppKit's tint.
                .menuStyle(.button)
                .buttonStyle(HoverRaiseStyle(horizontal: 7, vertical: 5))
                .menuIndicator(.hidden)
                .fixedSize()
                .onHover { hint = $0 ? "More" : nil }
                .accessibilityLabel("More options")
            } else {
                // ImageRenderer can't draw an AppKit menu; show its icon.
                footerGlyph("ellipsis").padding(.horizontal, 7).padding(.vertical, 5)
            }
        }
        .frame(height: 26)
        .padding(.horizontal, -7)
        .disabled(model.busy != nil)
    }

    private func footerGlyph(_ symbol: String) -> some View {
        Image(systemName: symbol)
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(Palette.muted)
            .frame(width: 16, height: 16)
    }

    private func footerIcon(_ symbol: String, help: String, working: Bool = false,
                            action: @escaping () -> Void) -> some View {
        Button(action: action) {
            if working {
                Spinner().frame(width: 16, height: 16)
            } else {
                footerGlyph(symbol)
            }
        }
        .buttonStyle(HoverRaiseStyle(horizontal: 7, vertical: 5))
        .help(help)
        .accessibilityLabel(help)
        .onHover { hint = $0 ? help : nil }
    }
}

/// The menu bar window grows with its content but never shrinks back on
/// its own. This keeps it exactly the content's height, top edge under the
/// bar, resizing in the same pass that measured the content so the two
/// never draw out of step.
@MainActor
final class WindowFitter {
    weak var window: NSWindow?
    private var height: CGFloat = 0
    private let keepVisible: Bool

    init(keepVisible: Bool = false) {
        self.keepVisible = keepVisible
    }

    func fit(height: CGFloat) {
        self.height = height
        fit()
    }

    func fit() {
        guard height > 0, let window else { return }
        let content = window.contentRect(forFrameRect: window.frame)
        guard abs(content.height - height) > 0.5 else { return }
        let fitted = NSRect(x: content.minX, y: content.maxY - height, width: content.width, height: height)
        var frame = window.frameRect(forContentRect: fitted)
        // The setup window can be dragged near the Dock before expanding.
        if keepVisible, let visible = window.screen?.visibleFrame {
            frame.origin.y = max(visible.minY, min(frame.minY, visible.maxY - frame.height))
        }
        window.setFrame(frame, display: true, animate: false)
    }
}

/// Hands the fitter its window the moment the view lands in one.
struct WindowReader: NSViewRepresentable {
    let fitter: WindowFitter

    func makeNSView(context: Context) -> NSView { Reader(fitter: fitter) }
    func updateNSView(_ view: NSView, context: Context) {}

    private final class Reader: NSView {
        let fitter: WindowFitter

        init(fitter: WindowFitter) {
            self.fitter = fitter
            super.init(frame: .zero)
        }

        required init?(coder: NSCoder) { fatalError() }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            fitter.window = window
            fitter.fit()
        }
    }
}
