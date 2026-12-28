// mDNSShark/DesignSystem/TapTarget.swift
import SwiftUI

extension View {
    /// Grows a button label to Apple's 44 point minimum, with the whole area taking the tap.
    func tapTarget() -> some View {
        frame(minWidth: 44, minHeight: 44).contentShape(Rectangle())
    }
}
