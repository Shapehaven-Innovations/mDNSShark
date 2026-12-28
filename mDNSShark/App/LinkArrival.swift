// mDNSShark/App/LinkArrival.swift
import SwiftUI

private struct LinkCountKey: EnvironmentKey { static let defaultValue = 0 }
private struct ClosedByPathKey: EnvironmentKey { static let defaultValue = false }

extension EnvironmentValues {
    /// How many links have reached or left this tab; a change means open sheets and pushed screens must go.
    var linkCount: Int {
        get { self[LinkCountKey.self] }
        set { self[LinkCountKey.self] = newValue }
    }

    /// True on a screen whose stack clears its own path for a link; a second dismissal would also close what the link opens.
    var closedByPath: Bool {
        get { self[ClosedByPathKey.self] }
        set { self[ClosedByPathKey.self] = newValue }
    }
}

extension View {
    /// Runs when a link needs this tab clear. Rebuilding the tab instead crashes UIKit's navigation bar while a sheet is open.
    func onLinkArrival(perform action: @escaping () -> Void) -> some View { modifier(LinkArrivalModifier(action: action)) }
}

private struct LinkArrivalModifier: ViewModifier {
    @Environment(\.linkCount) private var linkCount
    let action: () -> Void

    func body(content: Content) -> some View { content.onChange(of: linkCount) { action() } }
}

/// Pops a pushed screen when a link arrives.
struct PopsForLinks: ViewModifier {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.isPresented) private var isPresented
    @Environment(\.closedByPath) private var closedByPath

    func body(content: Content) -> some View {
        content.onLinkArrival { if isPresented, !closedByPath { dismiss() } }
    }
}
