// mDNSShark/DesignSystem/SharePresenter.swift
import UIKit

/// Presents a share sheet on the topmost controller, so it also works from inside a sheet such as Settings.
@MainActor
enum SharePresenter {
    static func topViewController() -> UIViewController? {
        let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
        var top = scene?.windows.first(where: \.isKeyWindow)?.rootViewController ?? scene?.windows.first?.rootViewController
        while let presented = top?.presentedViewController { top = presented }
        return top
    }

    enum Outcome { case notShown, cancelled, completed }

    private final class Choice { var completed: Bool? }

    /// Opens the sheet once a closing alert or sheet is gone, returns after it has closed, and then deletes `files`, also when it could not open.
    @discardableResult
    static func share(_ items: [Any], removing files: [URL] = []) async -> Outcome {
        defer { for file in files { try? FileManager.default.removeItem(at: file) } }
        guard let presenter = await settledViewController() else { return .notShown }
        let sheet = UIActivityViewController(activityItems: items, applicationActivities: nil)
        let choice = Choice()
        sheet.completionWithItemsHandler = { _, completed, _, _ in choice.completed = completed }
        sheet.popoverPresentationController?.sourceView = presenter.view
        presenter.present(sheet, animated: true)
        // The sheet gets its presenter a moment later; UIKit refuses a presentation silently, and then it never does.
        for _ in 0..<60 where sheet.presentingViewController == nil { try? await Task.sleep(for: .milliseconds(50)) }
        guard sheet.presentingViewController != nil else { return .notShown }
        // Watched instead of relying on the handler, which never runs when a deep link closes the sheet.
        while sheet.presentingViewController != nil || (choice.completed == nil && presenter.presentedViewController != nil) {
            try? await Task.sleep(for: .milliseconds(200))
        }
        if choice.completed == nil { try? await Task.sleep(for: .seconds(1)) }
        return choice.completed == true ? .completed : .cancelled
    }

    /// The topmost controller once nothing is opening or closing; nil when an alert stays up for three seconds.
    private static func settledViewController() async -> UIViewController? {
        for _ in 0..<60 {
            if let top = topViewController(), !(top is UIAlertController), !top.isBeingDismissed, !top.isBeingPresented { return top }
            try? await Task.sleep(for: .milliseconds(50))
        }
        return nil
    }
}
