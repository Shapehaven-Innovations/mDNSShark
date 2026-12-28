// mDNSShark/Security/ShareSheet.swift
import SwiftUI
import UIKit

struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]
    /// Gets false when the user cancelled.
    var onComplete: ((Bool) -> Void)?

    static func controller(items: [Any], onComplete: ((Bool) -> Void)?) -> UIActivityViewController {
        let controller = UIActivityViewController(activityItems: items, applicationActivities: nil)
        controller.completionWithItemsHandler = { _, completed, _, _ in onComplete?(completed) }
        return controller
    }

    func makeUIViewController(context: Context) -> UIActivityViewController { Self.controller(items: items, onComplete: onComplete) }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
