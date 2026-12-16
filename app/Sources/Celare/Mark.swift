import AppKit
import SwiftUI

/// The menu bar keeps a simple C with a status dot at 18 points.
enum Mark {
    static let unit: CGFloat = 24
    static let ringRadius: CGFloat = 8.5
    static let stroke: CGFloat = 3.2
    static let dotRadius: CGFloat = 2.6
    /// Half the opening, measured from the right.
    static let gap: CGFloat = 40

    static func ring(in rect: CGRect) -> Path {
        let s = rect.width / unit
        var p = Path()
        p.addArc(center: CGPoint(x: rect.midX, y: rect.midY), radius: ringRadius * s,
                 startAngle: .degrees(gap), endAngle: .degrees(360 - gap), clockwise: false)
        return p
    }

    static func dot(in rect: CGRect) -> Path {
        let r = dotRadius * rect.width / unit
        return Path(ellipseIn: CGRect(x: rect.midX - r, y: rect.midY - r, width: 2 * r, height: 2 * r))
    }

    /// The menu bar icon: the ring alone when disconnected, with its dot
    /// when connected. A template image, so macOS tints it for the bar.
    static func menuBarImage(connected: Bool) -> NSImage {
        let image = NSImage(size: NSSize(width: 18, height: 18), flipped: true) { rect in
            let s = rect.width / unit
            let center = NSPoint(x: rect.midX, y: rect.midY)
            let ring = NSBezierPath()
            ring.appendArc(withCenter: center, radius: ringRadius * s, startAngle: gap, endAngle: 360 - gap, clockwise: false)
            ring.lineWidth = stroke * s
            ring.lineCapStyle = .round
            NSColor.black.setStroke()
            ring.stroke()
            if connected {
                let r = dotRadius * s
                NSColor.black.setFill()
                NSBezierPath(ovalIn: NSRect(x: center.x - r, y: center.y - r, width: 2 * r, height: 2 * r)).fill()
            }
            return true
        }
        image.isTemplate = true
        return image
    }
}

/// The mark as a SwiftUI view, in the current foreground style.
struct MarkView: View {
    var dot = true

    var body: some View {
        Canvas { ctx, size in
            let side = min(size.width, size.height)
            let rect = CGRect(x: (size.width - side) / 2, y: (size.height - side) / 2, width: side, height: side)
            ctx.stroke(Mark.ring(in: rect), with: .foreground,
                       style: StrokeStyle(lineWidth: Mark.stroke * side / Mark.unit, lineCap: .round))
            if dot { ctx.fill(Mark.dot(in: rect), with: .foreground) }
        }
    }
}

/// The website mark on the macOS icon grid.
struct AppIconView: View {
    let logo: NSImage

    var body: some View {
        let tile = RoundedRectangle(cornerRadius: 185, style: .continuous)
        ZStack {
            tile.fill(Color(.sRGB, red: 253 / 255, green: 253 / 255, blue: 251 / 255))
                .overlay(tile.stroke(Color.black.opacity(0.14), lineWidth: 2))
                .shadow(color: .black.opacity(0.28), radius: 18, y: 12)
            Image(nsImage: logo)
        }
        .frame(width: 824, height: 824)
        .frame(width: 1024, height: 1024)
    }

    /// Only `make icon` reads the SVG, from the repository root.
    @MainActor
    static func write(to path: String) -> Bool {
        guard let logo = NSImage(contentsOfFile: "site/logo.svg") else { return false }
        // Rasterize the vector at its final size before SwiftUI draws it.
        logo.size = NSSize(width: 666, height: 666)
        let renderer = ImageRenderer(content: AppIconView(logo: logo))
        renderer.scale = 1
        guard let image = renderer.nsImage, let tiff = image.tiffRepresentation,
              let png = NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:]) else { return false }
        return (try? png.write(to: URL(fileURLWithPath: path))) != nil
    }
}
