import SwiftUI
import WidgetKit
import WidgetSnapshot

/// Widget colors. The status hex values mirror the app's status colors, which are app-only, and are chosen for contrast on the dark card.
enum WidgetPalette {
    static let text = Color(hex: 0xFAFAFA)
    static let secondary = Color.white.opacity(0.72)
    static let tertiary = Color.white.opacity(0.5)
    static let secure = Color(hex: 0x34C759)
    static let warning = Color(hex: 0xFF9F0A)
    static let critical = Color(hex: 0xFF3B30)
    static let ringTrack = Color.white.opacity(0.14)
    static let scanFill = Color.white.opacity(0.18)
    static let scanStroke = Color.white.opacity(0.28)

    /// The deep teal of the app icon, flat, in both appearances.
    static let background = Color(hex: 0x0B3039)
    /// The shark behind the content: dark enough that text over it keeps its contrast.
    static let shark = Color(hex: 0x183E47)

    static let tileFill = Color.white.opacity(0.08)

    /// Full color uses the status hex; tinted modes use white opacities. Outlined kinds are tertiary in both.
    static func color(for kind: StatusKind, mode: WidgetRenderingMode) -> Color {
        if kind.isOutlined { return tertiary }
        let tinted = mode == .accented || mode == .vibrant
        switch kind {
        case .secure: return tinted ? .white : secure
        case .warning: return tinted ? .white.opacity(0.72) : warning
        case .critical: return tinted ? .white.opacity(0.5) : critical
        case .pending: return tertiary
        }
    }

    static func isTinted(_ mode: WidgetRenderingMode) -> Bool { mode == .accented || mode == .vibrant }

    static let gridLine = Color.white.opacity(0.16)
    static let baseline = Color.white.opacity(0.3)

    /// Stacked chart segments; tinted modes spread critical and warning further apart than the capsule does.
    static func chartColor(for kind: StatusKind, mode: WidgetRenderingMode) -> Color {
        let tinted = isTinted(mode)
        switch kind {
        case .critical: return tinted ? .white : critical
        case .warning: return tinted ? .white.opacity(0.45) : warning
        default: return color(for: kind, mode: mode)
        }
    }
}

extension Color {
    init(hex: UInt32) {
        self.init(red: Double((hex >> 16) & 0xFF) / 255, green: Double((hex >> 8) & 0xFF) / 255,
                  blue: Double(hex & 0xFF) / 255)
    }
}
