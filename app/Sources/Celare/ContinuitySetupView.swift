import AppKit
import SwiftUI

/// MenuBarExtra has no document window. Create this one only on request,
/// and keep a second click from starting another installer.
@MainActor
final class ContinuitySetupWindow: NSObject, NSWindowDelegate {
    private var window: NSWindow?
    private var pairing: ContinuityPairing?

    func show(model: AppModel, updating: NodeView? = nil, editing: Bool = false) {
        if let pairing, !pairing.running, pairing.updating != updating || pairing.editing != editing {
            window?.close()
        }
        if window == nil {
            let pairing = ContinuityPairing(model: model, updating: updating, editing: editing)
            let fitter = WindowFitter(keepVisible: true)
            let content = ContinuitySetupView(pairing: pairing) { [weak self] in
                self?.window?.performClose(nil)
            }
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { fitter.fit(height: $0) }
            let host = NSHostingView(rootView: content)
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: host.fittingSize),
                                  styleMask: [.titled, .closable, .miniaturizable],
                                  backing: .buffered, defer: false)
            window.title = editing ? "Edit Flow Settings" : updating == nil ? "Set up Continuity" : "Update Gateway"
            window.titlebarAppearsTransparent = true
            window.backgroundColor = NSColor(Palette.paper)
            window.isReleasedWhenClosed = false
            window.isRestorable = false
            window.delegate = self
            host.sizingOptions = []
            window.contentView = host
            fitter.window = window
            window.center()
            self.pairing = pairing
            self.window = window
        }
        NSApp.activate()
        window?.makeKeyAndOrderFront(nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard let pairing, pairing.running else { return true }
        pairing.confirmStop = true
        return false
    }

    func windowWillClose(_ notification: Notification) {
        window = nil
        pairing = nil
    }
}

struct ContinuityForm: Equatable {
    var target = ""
    var name = "My VPS"
    var port = "8444"
    var alternate = ""
    var allPorts = false
    var fullTunnel = false
    var flow = FlowInput()

    var hasChanges: Bool {
        guard let saved = flow.original, let previous = saved.flowSettings else { return true }
        return flow.gateway != saved.address || gatewayPort != saved.port ||
            secondIP != FlowInput.alternate(saved) || allPorts != previous.allPorts ||
            fullTunnel != (saved.fullTunnel == true) || flow.resolver != previous.dns ||
            flow.coverChanged || (dualStack && flow.prefer != previous.prefer)
    }

    func matchesSettings(_ node: NodeView) -> Bool {
        guard let settings = node.flowSettings else { return flow.original == nil && !flow.coverChanged && flow.resolver.isEmpty && flow.prefer.isEmpty }
        guard settings.allPorts == allPorts, settings.dns == flow.resolver,
              settings.prefer == (dualStack ? flow.prefer : "") else { return false }
        if flow.coverChanged {
            return settings.cover == flow.domain && (flow.domain.isEmpty || settings.coverPort == Int(flow.coverPort))
        }
        return true
    }

    var host: String { target.trimmingCharacters(in: .whitespacesAndNewlines) }
    var profile: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    var secondIP: String { alternate.trimmingCharacters(in: .whitespacesAndNewlines) }
    var dualStack: Bool { !secondIP.isEmpty }

    func matchesAddresses(_ node: NodeView) -> Bool {
        let primaryHost = flow.original == nil ? host : flow.gateway
        guard dualStack else {
            if let primary = GatewayAddress(target: primaryHost), primary != GatewayAddress(node.address) { return false }
            return node.continuityAlternate == nil
        }
        guard let first = GatewayAddress(target: primaryHost), first == GatewayAddress(node.address),
              let other = GatewayAddress(secondIP), first.isIPv6 != other.isIPv6,
              let endpoint = node.continuityAlternate else { return false }
        let suffix = ":\(gatewayPort)"
        guard endpoint.hasSuffix(suffix) else { return false }
        let address = String(endpoint.dropLast(suffix.count))
        if other.isIPv6 {
            guard address.first == "[", address.last == "]" else { return false }
            return GatewayAddress(String(address.dropFirst().dropLast())) == other
        }
        return GatewayAddress(address) == other
    }

    var gatewayPort: Int { Int(port.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0 }
    var validPort: Bool { (1024...65535).contains(gatewayPort) }

    var advancedSummary: String {
        let label = validPort ? String(gatewayPort) : "Invalid port"
        let access = allPorts ? "All public ports" : "Web only"
        return "\(label) · \(access)" + (dualStack ? " · IPv4 + IPv6" : "")
    }
}

@MainActor
@Observable
final class ContinuityPairing {
    enum Stage: Equatable {
        case editing, working(String), failed(CLI.Failure), paired, terminal
    }

    let model: AppModel
    private let runner: ContinuitySetup
    let updating: NodeView?
    let editing: Bool
    private(set) var version: String?
    var blocked: String? {
        guard updating != nil else { return nil }
        if inUse { return "Switch to another VPN or disconnect before updating this gateway." }
        if model.serviceMissing { return "Install the background service from the Celare menu first." }
        if model.serviceOutdated { return "Click Update in the Celare menu to update the Mac service first. This can interrupt your VPN." }
        if model.busy != nil || model.connecting != nil { return "Wait for the current VPN change to finish." }
        return nil
    }
    private var inUse: Bool {
        guard let updating, let tunnel = model.tunnel else { return false }
        return tunnel.pending != nil || tunnel.isRecovering || (tunnel.hasSession && tunnel.node == updating.name)
    }
    private(set) var task: Task<Void, Never>?
    var stage = Stage.editing
    private(set) var expiresAt: Date?
    var contentHeight: CGFloat = 300
    var advanced = false
    var confirmStop = false
    var form = ContinuityForm() {
        didSet {
            // Text fields can write their existing value back when they gain focus.
            if form != oldValue, case .failed = stage { stage = .editing }
        }
    }

    init(model: AppModel, runner: ContinuitySetup? = nil, updating: NodeView? = nil, editing: Bool = false) {
        self.updating = updating
        self.editing = editing
        self.model = model
        self.runner = runner ?? ContinuitySetup(cli: model.cli)
        if let updating {
            form = ContinuityForm(target: updating.address, name: updating.name, port: String(updating.port),
                                  fullTunnel: updating.fullTunnel == true)
            if editing {
                form.alternate = FlowInput.alternate(updating)
                form.allPorts = updating.flowSettings?.allPorts == true
                form.flow = FlowInput(editing: updating)
                advanced = true
            }
        }
    }

    var running: Bool {
        if case .working = stage { return true }
        return false
    }

    func fail(_ failure: CLI.Failure) {
        if ["routing_required", "routing_mismatch", "invalid_port", "invalid_alternate", "invalid_cover", "invalid_cover_port", "invalid_address", "invalid_dns", "profile_taken", "port_taken"].contains(failure.code) {
            advanced = true
        }
        stage = .failed(failure)
    }

    func start() {
        guard !running, blocked == nil, form.hasChanges, !form.host.isEmpty, !form.profile.isEmpty else { return }
        let request = form
        expiresAt = nil
        version = nil
        if updating != nil { model.busy = editing ? "Saving Flow settings…" : "Updating gateway…" }
        stage = .working(updating == nil ? "Preparing setup…" : "Checking gateway…")
        task = Task {
            defer {
                if updating != nil { model.busy = nil }
                task = nil
                confirmStop = false
            }
            do {
                version = try await runner.run(
                    target: request.host, name: request.profile, port: request.gatewayPort,
                    allPorts: request.allPorts, fullTunnel: request.fullTunnel,
                    alternate: request.secondIP, update: updating != nil && !editing, flow: request.flow
                ) { message in
                    self.stage = .working(message)
                }
                // The profile can change between the helper finishing and
                // the app reloading it. Confirm what Celare actually read.
                guard await model.refreshNodes(),
                      let node = model.nodes.first(where: { $0.name == request.profile }),
                      node.source == "config", node.protocol == "continuity", node.transport == "flow",
                      node.port == request.gatewayPort,
                      (editing || updating == nil
                        ? request.matchesAddresses(node) && request.matchesSettings(node)
                        : updating?.address == node.address && updating?.continuityAlternate == node.continuityAlternate) else {
                    fail(CLI.Failure(code: "profile_unverified", message: "Couldn’t verify the saved profile.",
                                     hint: "Check your profiles in Celare, then retry."))
                    return
                }
                guard (node.fullTunnel == true) == request.fullTunnel else {
                    fail(ContinuitySetup.failure("routing_mismatch"))
                    return
                }
                // Use the earlier verified local certificate expiry. The
                // helper may have completed just before the pin expired.
                if let end = node.continuityExpiresAt, end <= .now {
                    fail(ContinuitySetup.failure("pairing_expired"))
                    return
                }
                expiresAt = node.continuityExpiresAt
                stage = .paired
            } catch is CancellationError {
                if updating != nil {
                    fail(ContinuitySetup.failure("update_interrupted"))
                    return
                }
                fail(CLI.Failure(code: "cancelled", message: "Setup stopped.",
                                 hint: "Installed components may remain. Retry with the same settings to resume."))
            } catch let error as CLI.Failure {
                // A failed HTTPS test can still leave a usable profile on disk.
                if ["probe_failed", "no_ipv4_route", "no_ipv6_route", "no_default_route"].contains(error.code) {
                    await model.refreshNodes()
                }
                fail(error)
            } catch {
                fail(CLI.Failure(code: "setup_failed", message: "Couldn’t pair this Mac.", hint: "Check your VPS and try again."))
            }
        }
    }

    func stop() {
        guard running else { return }
        stage = .working("Stopping setup…")
        task?.cancel()
    }

    func continueInTerminal() {
        guard case .failed(let failure) = stage, failure.code == "ssh_failed" else { return }
        do {
            try runner.openTerminal(target: form.host, name: form.profile, port: form.gatewayPort,
                                    allPorts: form.allPorts, fullTunnel: form.fullTunnel, alternate: form.secondIP, update: updating != nil && !editing, flow: form.flow)
            stage = .terminal
        } catch let error as CLI.Failure {
            fail(error)
        } catch {
            fail(CLI.Failure(code: "terminal_failed", message: "Couldn’t open Terminal.", hint: nil))
        }
    }
}

struct ContinuitySetupView: View {
    @Bindable var pairing: ContinuityPairing
    let close: () -> Void
    @FocusState private var focused: Field?
    private enum Field { case target, name, address, port, alternate, cover, coverPort, dns }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            switch pairing.stage {
            case .paired, .terminal:
                result
            case .editing, .working, .failed:
                header
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        Group {
                            if let node = pairing.updating, !pairing.editing {
                                updateFields(node)
                            } else {
                                fields
                                if pairing.form.fullTunnel { routingWarning }
                                if pairing.editing {
                                    detail(pairing.blocked ?? "Gateway changes may restart the service. Allow TCP and UDP on the selected port. Celare tests HTTPS before saving.")
                                } else {
                                    requirements
                                }
                            }
                        }
                        .disabled(pairing.running)
                        if case .failed(let failure) = pairing.stage {
                            ErrorNote(failure: failure) { pairing.stage = .editing }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { pairing.contentHeight = $0 }
                }
                .scrollBounceBehavior(.basedOnSize)
                .frame(height: min(pairing.contentHeight, max(260, (NSScreen.main?.visibleFrame.height ?? 800) - 250)))
                actions
            }
        }
        .padding(.horizontal, 26)
        .padding(.vertical, 22)
        .frame(width: 504)
        .fixedSize(horizontal: false, vertical: true)
        .foregroundStyle(Palette.ink, Palette.muted)
        .background(Palette.paper)
        .onAppear { focused = .target }
        .task {
            if pairing.updating != nil { await pairing.model.refreshTunnel() }
        }
        .onChange(of: pairing.stage) { _, stage in
            guard case .failed(let error) = stage else { return }
            switch error.code {
            case "invalid_target": focused = .target
            case "invalid_name": focused = .name
            case "invalid_port": focused = .port
            case "invalid_alternate": focused = .alternate
            case "invalid_address": focused = .address
            case "invalid_dns": focused = .dns
            case "invalid_cover": focused = .cover
            case "invalid_cover_port": focused = .coverPort
            default: break
            }
        }
        .alert(pairing.updating == nil ? "Stop setting up Continuity?" : "Stop updating this gateway?", isPresented: $pairing.confirmStop) {
            Button("Keep Going", role: .cancel) {}
            Button(pairing.updating == nil ? "Stop Setup" : "Stop Update", role: .destructive) { pairing.stop() }
        } message: {
            Text(pairing.updating == nil ? "Components already installed on this Mac or your VPS will stay in place."
                 : "An unconfirmed update will be rolled back on the VPS. Retry to check the installed version.")
        }
    }

    private func headline(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 23, weight: .bold))
            .tracking(-0.7)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityAddTraits(.isHeader)
    }

    private var header: some View {
        HStack(spacing: 15) {
            CelareLogo()
                .frame(width: 44, height: 44)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                if let node = pairing.updating {
                    headline(pairing.editing ? "Edit Flow Settings" : "Update Gateway")
                    detail(node.name + " · Port " + String(node.port))
                } else {
                    headline("Pair your VPS")
                    detail("Set up Flow and test it without switching VPNs.")
                }
            }
        }
    }

    private func input(_ label: String, prompt: String, text: Binding<String>, field: Field) -> some View {
        let border = RoundedRectangle(cornerRadius: 9, style: .continuous)
        return TextField("", text: text)
            .labelsHidden()
            .textFieldStyle(.plain)
            .font(.system(size: 13))
            .focused($focused, equals: field)
            .overlay(alignment: .leading) {
                if text.wrappedValue.isEmpty {
                    Text(prompt)
                        .font(.system(size: 13))
                        .foregroundStyle(Palette.muted)
                        .allowsHitTesting(false)
                        .accessibilityHidden(true)
                }
            }
            .padding(.horizontal, 11)
            .frame(height: 33)
            .background {
                border.fill(Palette.ink.opacity(0.035))
                    .onTapGesture { focused = field }
            }
            .overlay(border.strokeBorder(focused == field ? Palette.blue : Palette.ink.opacity(0.18),
                                         lineWidth: focused == field ? 1.5 : 0.75))
            .accessibilityLabel(label)
            .accessibilityHint(prompt)
    }

    private func updateFields(_ node: NodeView) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("VPS IP or SSH alias").fontWeight(.medium)
            input("VPS IP or SSH alias", prompt: "Your server address or alias", text: $pairing.form.target, field: .target)
            detail(node.transport == "flow"
                   ? "Celare checks the installed version over SSH and restarts the gateway only if it needs an update."
                   : "Celare will move this gateway to Flow and restart it. Your profile, certificates, access and routing stay the same.")
            if !pairing.running, let blocked = pairing.blocked {
                detail(blocked)
            } else {
                detail("If the HTTPS test fails, the gateway returns to its previous version.")
            }
        }
    }

    private var fields: some View {
        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 10) {
            GridRow {
                Text(pairing.editing ? "SSH host" : "VPS IP or SSH alias").fontWeight(.medium)
                input("VPS IP or SSH alias", prompt: "Your server address or alias", text: $pairing.form.target, field: .target)
            }
            if pairing.editing {
                GridRow {
                    Text("Gateway IP").fontWeight(.medium)
                    input("Gateway IP", prompt: "Primary address", text: $pairing.form.flow.address, field: .address)
                }
            } else {
                GridRow {
                    Text("Profile name").fontWeight(.medium)
                    input("Profile name", prompt: "My VPS", text: $pairing.form.name, field: .name)
                }
                advancedButton.gridCellUnsizedAxes(.horizontal)
            }
            if pairing.advanced {
                GridRow {
                    Text("Gateway port").fontWeight(.medium)
                    input("Gateway port", prompt: "8444", text: $pairing.form.port, field: .port)
                        .frame(width: 88)
                        .help("A TCP and UDP port from 1024 to 65535.")
                }
                GridRow {
                    Text("Second IP").fontWeight(.medium)
                    input("Second IP", prompt: "Optional · same VPS", text: $pairing.form.alternate, field: .alternate)
                        .help("For a new gateway, enter a public IPv4 and IPv6 on the same VPS. Both use the gateway port.")
                }
                if pairing.form.dualStack {
                    GridRow {
                        Text("Prefer").fontWeight(.medium)
                        Picker("IP preference", selection: $pairing.form.flow.prefer) {
                            Text("Auto").tag("")
                            Text("IPv4").tag("ipv4")
                            Text("IPv6").tag("ipv6")
                        }
                        .labelsHidden()
                        .pickerStyle(.segmented)
                        .help("Auto tries the primary IP first. Both addresses remain available for fallback.")
                    }
                }
                GridRow {
                    Text("Cover domain").fontWeight(.medium)
                    HStack(spacing: 8) {
                        input("Cover domain", prompt: "www.apple.com", text: $pairing.form.flow.cover, field: .cover)
                            .help("Leave empty to use the default domain and port.")
                        input("Cover port", prompt: "Saved", text: $pairing.form.flow.coverPort, field: .coverPort)
                            .frame(width: 76)
                            .disabled(pairing.form.flow.domain.isEmpty)
                            .help("Destination port on the cover host. Default is 443.")
                    }
                }
                GridRow {
                    Text("Access").fontWeight(.medium)
                    PairingChoice(label: "Access", first: "Web only", second: "All public ports",
                                  firstHint: "TCP ports 80 and 443, and UDP port 443.",
                                  secondHint: "Public TCP and UDP ports except DNS on port 53.",
                                  selection: $pairing.form.allPorts)
                }
                GridRow {
                    Text("Routing").fontWeight(.medium)
                    PairingChoice(label: "Routing", first: "My rules", second: "Full tunnel",
                                  firstHint: "Keep your blocks, direct routes and DNS settings.",
                                  secondHint: "Skip all rules, including blocks. Route DNS through the tunnel.",
                                  selection: $pairing.form.fullTunnel)
                }
                GridRow {
                    Text("DNS over HTTPS").fontWeight(.medium)
                    input("DNS over HTTPS", prompt: pairing.form.fullTunnel ? "https://1.1.1.1/dns-query" : "Use global DNS",
                          text: $pairing.form.flow.dns, field: .dns)
                        .help("Override DNS for this profile with https://IP/dns-query. Clear to reset.")
                }
            }
        }
    }

    private var advancedButton: some View {
        Button {
            if pairing.advanced && (focused == .port || focused == .alternate) { focused = nil }
            pairing.advanced.toggle()
        } label: {
            HStack(spacing: 7) {
                Image(systemName: pairing.advanced ? "chevron.down" : "chevron.right")
                    .font(.system(size: 11, weight: .bold))
                    .frame(width: 12)
                    .accessibilityHidden(true)
                Text("Advanced").fontWeight(.semibold)
                Spacer(minLength: 8)
                if !pairing.advanced { detail(pairing.form.advancedSummary) }
            }
            .foregroundStyle(Palette.blue)
            .frame(maxWidth: .infinity, minHeight: 32)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("continuity.advanced")
        .accessibilityLabel("Advanced")
        .accessibilityValue(pairing.advanced ? "Expanded" : "Collapsed, \(pairing.form.advancedSummary)")
    }

    private var routingWarning: some View {
        NoteCard(tint: .orange) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                Text("Full tunnel skips all rules, including blocks. DNS goes through the tunnel.")
                    .font(.system(size: 12))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func detail(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 12.5))
            .foregroundStyle(Palette.muted)
            .lineSpacing(1)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var requirements: some View {
        VStack(alignment: .leading, spacing: 9) {
            Divider().padding(.bottom, 6)
            let port = pairing.form.validPort ? "port \(pairing.form.gatewayPort)" : "the gateway port"
            Label {
                detail("Linux with systemd · Root SSH · TCP and UDP on \(port)")
                    .help("Allow TCP and UDP on \(port) in both your VPS and provider firewalls.")
            } icon: { Image(systemName: "server.rack").frame(width: 16) }
            Label {
                detail("Celare includes Flow. macOS may ask for approval.")
            } icon: { Image(systemName: "lock").frame(width: 16) }
        }
        .foregroundStyle(Palette.muted)
    }

    private var actions: some View {
        HStack(spacing: 10) {
            if case .working(let message) = pairing.stage {
                Spinner(size: .small)
                Text(message).font(.callout.weight(.medium)).fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Stop…") { pairing.confirmStop = true }
                    .buttonStyle(RaisedButtonStyle())
                    .keyboardShortcut(.cancelAction)
            } else {
                if case .failed(let failure) = pairing.stage, failure.code == "ssh_failed" {
                    Button("Continue in Terminal…") { pairing.continueInTerminal() }
                        .buttonStyle(.link)
                        .foregroundStyle(Palette.blue)
                }
                Spacer()
                Button("Cancel", action: close)
                    .buttonStyle(RaisedButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button(action: pairing.start) {
                    if case .failed = pairing.stage {
                        Text("Try Again")
                    } else {
                        Text(pairing.editing ? "Save Settings" : pairing.updating == nil ? "Pair VPS" : "Update Gateway")
                    }
                }
                .buttonStyle(PrimaryBarStyle())
                .frame(width: pairing.updating == nil ? 112 : 150)
                .keyboardShortcut(.defaultAction)
                .disabled(!pairing.form.hasChanges || pairing.blocked != nil || pairing.form.host.isEmpty || pairing.form.profile.isEmpty)
            }
        }
    }

    private var result: some View {
        VStack(spacing: 14) {
            let paired = pairing.stage == .paired
            Image(systemName: paired ? "checkmark.circle.fill" : "terminal")
                .font(.system(size: 42))
                .foregroundStyle(Palette.blue)
                .accessibilityHidden(true)
            if paired {
                headline("“\(pairing.form.profile)” is ready")
            } else {
                headline(pairing.updating == nil ? "Finish pairing in Terminal" : "Finish updating in Terminal")
            }
            if paired {
                if let version = pairing.version { detail(version) }
                if let expiry = pairing.expiresAt {
                    detail("HTTPS verified · Expires \(expiry.formatted(date: .abbreviated, time: .shortened))")
                } else {
                    detail("HTTPS verified")
                }
                if !pairing.model.serviceMissing && !pairing.model.serviceOutdated {
                    if pairing.model.tunnel?.hasSession != true {
                        detail("Select the profile, then click Connect.")
                    } else if pairing.model.tunnel?.node != pairing.form.profile {
                        detail(pairing.form.fullTunnel ? "Select the profile to switch VPNs."
                               : "Right-click the profile to try it for a minute.")
                    }
                }
            } else {
                detail(pairing.updating == nil ? "Sign in over SSH. The profile will appear in Celare." : "Sign in over SSH and wait for the update to finish before reconnecting.")
            }
            if pairing.model.serviceMissing || pairing.model.serviceOutdated {
                NoteCard(tint: .orange) {
                    Text(pairing.model.serviceMissing
                         ? "Install Celare’s background service from the menu before connecting."
                         : "Update the background service in Celare’s menu first. This can interrupt your VPN.")
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Button("Done", action: close)
                .buttonStyle(PrimaryBarStyle())
                .frame(width: 112)
                .keyboardShortcut(.defaultAction)
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
    }
}

/// Use the native control's equal distribution so both rows fill the
/// same column, even when their labels have different intrinsic widths.
private struct PairingChoice: NSViewRepresentable {
    let label: String
    let first: String
    let second: String
    let firstHint: String
    let secondHint: String
    @Binding var selection: Bool
    @Environment(\.isEnabled) private var isEnabled

    @MainActor
    final class Coordinator: NSObject {
        var value: Binding<Bool>
        init(_ value: Binding<Bool>) { self.value = value }

        @objc func select(_ control: NSSegmentedControl) {
            value.wrappedValue = control.selectedSegment == 1
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator($selection) }

    func makeNSView(context: Context) -> NSSegmentedControl {
        let control = NSSegmentedControl(labels: [first, second], trackingMode: .selectOne,
                                         target: context.coordinator, action: #selector(Coordinator.select))
        control.segmentDistribution = .fillEqually
        control.setAccessibilityLabel(label)
        control.setToolTip(firstHint, forSegment: 0)
        control.setToolTip(secondHint, forSegment: 1)
        control.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return control
    }

    func updateNSView(_ control: NSSegmentedControl, context: Context) {
        context.coordinator.value = $selection
        control.selectedSegment = selection ? 1 : 0
        control.isEnabled = isEnabled
    }
}
