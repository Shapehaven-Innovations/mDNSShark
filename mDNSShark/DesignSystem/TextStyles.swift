// mDNSShark/DesignSystem/TextStyles.swift
import SwiftUI

/// The named text styles of the app's lists and pages. All follow the user's text size setting.
extension Font {
    // Rows
    static let rowTitle = Font.body.weight(.semibold)
    static let rowText = Font.body
    /// Addresses, bytes and other values read character by character.
    static let rowCode = Font.body.monospaced()
    /// Numbers that change in place.
    static let rowNumber = Font.body.monospacedDigit()
    static let rowIcon = Font.title2
    /// Small symbols beside a text: the Bluetooth mark, a chevron.
    static let rowMark = Font.caption
    static let rowCheckmark = Font.caption.weight(.semibold)

    // Top of a page or sheet
    static let pageTitle = Font.title2.bold()
    static let pageIcon = Font.largeTitle
    static let featureTitle = Font.body.bold()
    static let pageCode = Font.title3.monospaced().weight(.semibold)

    // Buttons that are only a symbol
    static let symbolButton = Font.title3
    static let scanSymbol = Font.title2.weight(.semibold)
    static let stopSymbol = Font.caption.weight(.bold)
}
