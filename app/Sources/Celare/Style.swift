import AppKit
import SwiftUI

// Select the property wrapper explicitly. The macOS 27 SDK also exports
// a State macro whose plugin ships with Xcode but not Command Line Tools.
typealias ViewState<Value> = SwiftUI.State<Value>

// Shared with the Celare site. The dark palette preserves the contrast
// between small captions, the selected profile and the window.
enum Palette {
    static let paper = adaptive(0xfdfdfb, 0x16171b)
    static let ink = adaptive(0x14161b, 0xf9f9f6)
    static let muted = adaptive(0x606571, 0xb5b9c5)
    static let blue = adaptive(0x2055dc, 0x8aafff)
    static let blueDot = blue
    static let cobalt = Color(.sRGB, red: 32 / 255, green: 85 / 255, blue: 220 / 255)
    static let surface = adaptive(0xedeeef, 0x292b32)
    static let line = ink.opacity(0.12)

    private static func adaptive(_ light: Int, _ dark: Int) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let rgb = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: CGFloat((rgb >> 16) & 255) / 255,
                           green: CGFloat((rgb >> 8) & 255) / 255,
                           blue: CGFloat(rgb & 255) / 255, alpha: 1)
        })
    }
}

@MainActor
enum Artwork {
    static let logo = image("logo", size: NSSize(width: 96, height: 96))
    static let agent = image("agent", size: NSSize(width: 156, height: 144))

    private static func image(_ name: String, size: NSSize) -> NSImage? {
        guard let file = Bundle.main.url(forResource: name, withExtension: "svg"),
              let image = NSImage(contentsOf: file) else { return nil }
        image.size = size
        return image
    }
}

struct CelareLogo: View {
    var body: some View {
        Group {
            if let logo = Artwork.logo {
                Image(nsImage: logo).renderingMode(.template).resizable().scaledToFit()
            } else {
                MarkView()
            }
        }
        .foregroundStyle(Palette.blue)
        .accessibilityHidden(true)
    }
}

struct PrimaryBarStyle: ButtonStyle {
    var height: CGFloat = 34
    @Environment(\.isEnabled) private var isEnabled
    @ViewState private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let highlighted = isEnabled && (hovering || configuration.isPressed)
        return configuration.label
            .labelStyle(BarLabelStyle())
            .font(.system(size: height > 34 ? 13.5 : 12.5, weight: .semibold))
            .foregroundStyle(highlighted ? Color.white : Palette.paper)
            .padding(.horizontal, 8)
            .frame(maxWidth: .infinity)
            .frame(height: height)
            .background(highlighted ? Palette.cobalt : Palette.ink, in: Capsule())
            .opacity(isEnabled ? (configuration.isPressed ? 0.84 : 1) : 0.46)
            .contentShape(Capsule())
            .onHover { hovering = $0 }
    }
}

struct BarFill: View {
    let fraction: Double

    var body: some View {
        GeometryReader { geo in
            Palette.paper.opacity(0.19)
                .frame(width: geo.size.width * min(1, max(0, fraction)))
        }
        .clipShape(Capsule())
        .allowsHitTesting(false)
    }
}

struct RaisedButtonStyle: ButtonStyle {
    var height: CGFloat = 34
    @Environment(\.isEnabled) private var isEnabled
    @ViewState private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: height < 30 ? 11 : 12.5, weight: .semibold))
            .padding(.horizontal, height < 30 ? 10 : 14)
            .frame(height: height)
            .background(hovering ? Palette.blue.opacity(configuration.isPressed ? 0.18 : 0.11) : Palette.surface, in: Capsule())
            .opacity(isEnabled ? 1 : 0.5)
            .contentShape(Capsule())
            .onHover { hovering = $0 && isEnabled }
    }
}

struct HoverRaiseStyle: ButtonStyle {
    var radius: CGFloat = 8
    var horizontal: CGFloat = 8
    var vertical: CGFloat = 5
    var selected = false
    @ViewState private var hovering = false
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        let over = hovering || configuration.isPressed
        let fill = selected ? Palette.blue.opacity(over ? 0.16 : 0.09)
            : over ? Palette.ink.opacity(configuration.isPressed ? 0.12 : 0.06) : Color.clear
        return configuration.label
            .padding(.horizontal, horizontal)
            .padding(.vertical, vertical)
            .background(fill, in: RoundedRectangle(cornerRadius: radius, style: .continuous))
            .opacity(isEnabled ? 1 : 0.5)
            .contentShape(Rectangle())
            .onHover { hovering = $0 && isEnabled }
    }
}

extension Font {
    static let mono = Font.system(size: 11, weight: .regular, design: .monospaced)
}

/// Icon and title for the primary bar, the icon a touch lighter.
struct BarLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 6) {
            configuration.icon.font(.system(size: 11.5, weight: .bold)).opacity(0.9)
            configuration.title
        }
    }
}

/// A spinner. ImageRenderer can't draw ProgressView, so snapshots get a
/// still glyph in its place.
struct Spinner: View {
    var size: ControlSize = .mini
    @Environment(\.snapshot) private var snapshot

    var body: some View {
        if snapshot {
            Image(systemName: "circle.dotted").font(.system(size: size == .mini ? 11 : 14, weight: .semibold))
        } else {
            ProgressView().controlSize(size)
        }
    }
}

private struct SnapshotKey: EnvironmentKey {
    static let defaultValue = false
}

extension EnvironmentValues {
    var snapshot: Bool {
        get { self[SnapshotKey.self] }
        set { self[SnapshotKey.self] = newValue }
    }
}
