import AppKit
import SwiftUI

/// MenuBarExtra has no document window. Create this one only on request,
/// and keep a second click from starting another installer.
@MainActor
final class ContinuitySetupWindow: NSObject, NSWindowDelegate {
    private var window: NSWindow?
    private var pairing: ContinuityPairing?

    func show(model: AppModel) {
        if window == nil {
            let pairing = ContinuityPairing(model: model)
            let fitter = WindowFitter(keepVisible: true)
            let content = ContinuitySetupView(pairing: pairing) { [weak self] in
                self?.window?.performClose(nil)
            }
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { fitter.fit(height: $0) }
            let host = NSHostingView(rootView: content)
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: host.fittingSize),
                                  styleMask: [.titled, .closable, .miniaturizable],
                                  backing: .buffered, defer: false)
            window.title = "Set up Continuity"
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
    var port = "8443"
    var allPorts = false
    var fullTunnel = false

    var host: String { target.trimmingCharacters(in: .whitespacesAndNewlines) }
    var profile: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    var gatewayPort: Int { Int(port.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0 }
    var validPort: Bool { (1024...65535).contains(gatewayPort) }
}

@MainActor
@Observable
final class ContinuityPairing {
    enum Stage: Equatable {
        case editing, working(String), failed(CLI.Failure), paired, terminal
    }

    let model: AppModel
    private let runner: ContinuitySetup
    private(set) var task: Task<Void, Never>?
    var stage = Stage.editing
    var advanced = false
    var confirmStop = false
    var form = ContinuityForm() {
        didSet {
            // Text fields can write their existing value back when they gain focus.
            if form != oldValue, case .failed = stage { stage = .editing }
        }
    }

    init(model: AppModel, runner: ContinuitySetup? = nil) {
        self.model = model
        self.runner = runner ?? ContinuitySetup(cli: model.cli)
    }

    var running: Bool {
        if case .working = stage { return true }
        return false
    }

    var needsInstall: Bool { runner.needsHomebrewInstall }
    var canInstall: Bool { runner.canInstall }

    func fail(_ failure: CLI.Failure) {
        if failure.code == "routing_required" || failure.code == "invalid_port" {
            advanced = true
        }
        stage = .failed(failure)
    }

    func start() {
        guard !running, !form.host.isEmpty, !form.profile.isEmpty, canInstall else { return }
        let request = form
        stage = .working("Preparing setup…")
        task = Task {
            defer {
                task = nil
                confirmStop = false
            }
            do {
                try await runner.run(target: request.host, name: request.profile, port: request.gatewayPort,
                                     allPorts: request.allPorts, fullTunnel: request.fullTunnel) { message in
                    self.stage = .working(message)
                }
                await model.refreshNodes()
                stage = .paired
            } catch is CancellationError {
                fail(CLI.Failure(code: "cancelled", message: "Setup stopped.",
                                 hint: "Installed components may remain. Retry with the same settings to resume."))
            } catch let error as CLI.Failure {
                // A failed HTTPS test can still leave a usable profile on disk.
                if error.code == "probe_failed" { await model.refreshNodes() }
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
                                    allPorts: form.allPorts, fullTunnel: form.fullTunnel)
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
    private enum Field { case target, name, port }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            switch pairing.stage {
            case .paired, .terminal:
                result
            case .editing, .working, .failed:
                header
                VStack(alignment: .leading, spacing: 16) {
                    fields
                    advanced
                    requirements
                }
                .disabled(pairing.running)
                if case .failed(let failure) = pairing.stage {
                    ErrorNote(failure: failure) { pairing.stage = .editing }
                }
                actions
            }
        }
        .padding(.horizontal, 26)
        .padding(.vertical, 22)
        .frame(width: 478)
        .fixedSize(horizontal: false, vertical: true)
        .foregroundStyle(Palette.ink, Palette.muted)
        .background(Palette.paper)
        .tint(Palette.blue)
        .onAppear { focused = .target }
        .onChange(of: pairing.stage) { _, stage in
            guard case .failed(let error) = stage else { return }
            switch error.code {
            case "invalid_target": focused = .target
            case "invalid_name": focused = .name
            case "invalid_port": focused = .port
            default: break
            }
        }
        .alert("Stop setting up Continuity?", isPresented: $pairing.confirmStop) {
            Button("Keep Going", role: .cancel) {}
            Button("Stop Setup", role: .destructive) { pairing.stop() }
        } message: {
            Text("Components already installed on this Mac or your VPS will stay in place.")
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
                headline("Pair this Mac with your VPS")
                detail("Celare installs the gateway over SSH, then tests it without switching your VPN.")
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

    private var fields: some View {
        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 10) {
            GridRow {
                Text("VPS IP or SSH alias").fontWeight(.medium)
                input("VPS IP or SSH alias", prompt: "203.0.113.5 or my-server", text: $pairing.form.target, field: .target)
            }
            GridRow {
                Text("Profile name").fontWeight(.medium)
                input("Profile name", prompt: "My VPS", text: $pairing.form.name, field: .name)
            }
        }
    }

    private var advanced: some View {
        VStack(alignment: .leading, spacing: 9) {
            DisclosureGroup(isExpanded: $pairing.advanced) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("Gateway port").fontWeight(.medium)
                        input("Gateway port", prompt: "8443", text: $pairing.form.port, field: .port)
                            .frame(width: 78)
                        detail("TCP and UDP")
                    }
                    Picker("Access", selection: $pairing.form.allPorts) {
                        Text("Web only").tag(false)
                        Text("All public ports").tag(true)
                    }
                    .pickerStyle(.segmented)
                    detail(pairing.form.allPorts
                           ? "All public TCP and UDP ports except DNS on port 53."
                           : "Web traffic on TCP ports 80 and 443, and UDP port 443.")
                    Toggle("Use separate routing", isOn: $pairing.form.fullTunnel)
                        .toggleStyle(.checkbox)
                }
                .padding(.top, 9)
            } label: {
                HStack {
                    Text("Advanced").fontWeight(.semibold).foregroundStyle(Palette.blue)
                    Spacer()
                    if !pairing.advanced {
                        let port = pairing.form.validPort ? String(pairing.form.gatewayPort) : "Invalid port"
                        detail("\(port) · \(pairing.form.allPorts ? "All public ports" : "Web only")")
                    }
                }
            }
            if pairing.advanced || pairing.form.fullTunnel {
                NoteCard(tint: .orange) {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                        Text("When enabled, only this profile skips all custom rules, including blocks. DNS uses 1.1.1.1 through the tunnel.")
                            .font(.system(size: 12))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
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
                detail("Your Linux VPS needs root SSH access. Open \(port) for TCP and UDP on the VPS and at your provider.")
            } icon: { Image(systemName: "server.rack").frame(width: 16) }
            Label {
                if !pairing.canInstall {
                    detail("Install Homebrew or Continuity, then reopen setup.")
                } else if pairing.needsInstall {
                    detail("Homebrew will install or update Continuity. macOS may ask for administrator approval.")
                } else {
                    detail("macOS may ask for approval to install the helper.")
                }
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
                        Text("Pair VPS")
                    }
                }
                .buttonStyle(PrimaryBarStyle())
                .frame(width: 112)
                .keyboardShortcut(.defaultAction)
                .disabled(!pairing.canInstall || pairing.form.host.isEmpty || pairing.form.profile.isEmpty)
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
            headline(paired ? "“\(pairing.form.profile)” is ready" : "Finish pairing in Terminal")
            if paired {
                detail(pairing.model.tunnel?.isUp == true
                       ? "The HTTPS test passed. Selecting this profile in Celare’s menu switches your active VPN immediately."
                       : "The HTTPS test passed. Select this profile in Celare’s menu, then click Connect.")
            } else {
                detail("Follow the SSH prompts in Terminal. When setup finishes, your profile will appear in Celare’s menu.")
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
