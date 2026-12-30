// mDNSShark/DesignSystem/AppColors.swift
import SwiftUI

extension SecurityStatus {
    /// The plain status colour for symbols, dots and borders; text and badges use `textColor` and `badgeColor`.
    var color: Color {
        switch self {
        case .pending, .notChecked, .accepted: return AppColors.pending
        case .noFindings: return AppColors.secure
        case .informational: return AppColors.info
        case .warning:  return AppColors.warning
        case .critical: return AppColors.critical
        }
    }

    var textColor: Color {
        switch self {
        case .pending, .notChecked, .accepted: return AppColors.pendingText
        case .noFindings: return AppColors.secureText
        case .informational: return AppColors.infoText
        case .warning:  return AppColors.warningText
        case .critical: return AppColors.criticalText
        }
    }

    var badgeColor: Color {
        switch self {
        case .pending, .notChecked, .accepted: return AppColors.Badge.neutral
        case .noFindings: return AppColors.Badge.secure
        case .informational: return AppColors.Badge.info
        case .warning:  return AppColors.Badge.warning
        case .critical: return AppColors.Badge.critical
        }
    }
}

extension Severity {
    var color: Color {
        switch self {
        case .critical:      return AppColors.critical
        case .warning:       return AppColors.warning
        case .informational: return AppColors.info
        }
    }

    var textColor: Color {
        switch self {
        case .critical:      return AppColors.criticalText
        case .warning:       return AppColors.warningText
        case .informational: return AppColors.infoText
        }
    }
}

enum AppColors {
    // System colours for symbols, dots, borders and tints. They follow dark mode and Increase Contrast.
    static let secure      = Color(.systemGreen)
    static let warning     = Color(.systemOrange)
    static let critical    = Color(.systemRed)
    static let info        = Color(.systemBlue)
    static let pending     = Color(.systemGray)

    // Coloured text: dark shades on light surfaces, bright ones on dark surfaces, at least 4.5:1 on both.
    static let secureText   = text(light: 0x1B7032, dark: 0x30D158)
    static let warningText  = text(light: 0x8A5000, dark: 0xFFB340)
    static let criticalText = text(light: 0xC1190F, dark: 0xFF6961)
    static let infoText     = text(light: 0x0058C2, dark: 0x409CFF)
    static let pendingText  = text(light: 0x5F5F66, dark: 0x98989D)

    /// Badge fills, the same in light and dark because the badge text is always white.
    enum Badge {
        static let secure   = Color(hex: 0x1B7032)
        static let warning  = Color(hex: 0x8A5000)
        static let critical = Color(hex: 0xC1190F)
        static let info     = Color(hex: 0x0058C2)
        static let neutral  = Color(hex: 0x5F5F66)
        static let purple   = Color(hex: 0x7E3AAE)
        static let teal     = Color(hex: 0x0E6A78)
        static let all = [secure, warning, critical, info, neutral, purple, teal]
    }

    private static func text(light: UInt32, dark: UInt32) -> Color {
        Color(UIColor { UIColor(Color(hex: $0.userInterfaceStyle == .dark ? dark : light)) })
    }

    enum PacketProtocol {
        static func color(for name: String) -> Color {
            switch name.uppercased() {
            case "DNS":   return Badge.warning
            case "TCP":   return Badge.purple
            case "UDP":   return Badge.teal
            case "ICMP":  return Badge.critical
            case "MDNS":  return Badge.info
            case "HTTPS": return Badge.secure
            default:      return Badge.neutral
            }
        }
    }
}

private extension Color {
    init(hex: UInt32) {
        self.init(red: Double(hex >> 16 & 0xFF) / 255, green: Double(hex >> 8 & 0xFF) / 255, blue: Double(hex & 0xFF) / 255)
    }
}
