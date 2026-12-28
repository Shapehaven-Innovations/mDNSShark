import Testing
import SwiftUI
import UIKit
@testable import mDNSShark

@MainActor
@Suite("Status colours read as text")
struct AppColorsContrastTests {
    private func luminance(_ color: UIColor) -> Double {
        var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
        color.getRed(&r, green: &g, blue: &b, alpha: &a)
        func linear(_ c: CGFloat) -> Double { c <= 0.03928 ? Double(c) / 12.92 : pow((Double(c) + 0.055) / 1.055, 2.4) }
        return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    }

    private func contrast(_ a: UIColor, _ b: UIColor) -> Double {
        let (x, y) = (luminance(a), luminance(b))
        return (max(x, y) + 0.05) / (min(x, y) + 0.05)
    }

    /// Resolves the way SwiftUI draws it.
    private func drawn(_ color: Color, _ scheme: ColorScheme) -> UIColor {
        var environment = EnvironmentValues()
        environment.colorScheme = scheme
        return UIColor(cgColor: color.resolve(in: environment).cgColor)
    }

    @Test("every status text colour has 4.5:1 on every surface", arguments: [ColorScheme.light, .dark])
    func textContrast(scheme: ColorScheme) {
        let texts = SecurityStatus.allCases.map(\.textColor) + [Severity.critical, .warning, .informational].map(\.textColor)
        let surfaces = [UIColor.systemBackground, .systemGroupedBackground, .secondarySystemGroupedBackground].map { Color($0) }
        for text in texts {
            for surface in surfaces {
                let ratio = contrast(drawn(text, scheme), drawn(surface, scheme))
                #expect(ratio >= 4.5, "\(text) on \(surface): \(ratio)")
            }
        }
    }

    @Test("white badge text has 4.5:1 on every badge fill") func badgeContrast() {
        for fill in AppColors.Badge.all {
            #expect(contrast(.white, UIColor(fill)) >= 4.5)
        }
    }

    @Test("symbols and dots use the system colours") func fillsAreSystemColours() {
        #expect(AppColors.secure == Color(.systemGreen))
        #expect(AppColors.warning == Color(.systemOrange))
        #expect(AppColors.critical == Color(.systemRed))
        #expect(AppColors.info == Color(.systemBlue))
    }
}
