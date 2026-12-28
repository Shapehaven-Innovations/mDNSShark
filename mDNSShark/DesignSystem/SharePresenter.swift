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

    /// False when there is nothing to present on; `completion` then never runs. It gets false when the user cancelled.
    @discardableResult
    static func share(_ items: [Any], completion: ((Bool) -> Void)? = nil) -> Bool {
        guard let presenter = topViewController() else { return false }
        let sheet = UIActivityViewController(activityItems: items, applicationActivities: nil)
        sheet.completionWithItemsHandler = { _, completed, _, _ in completion?(completed) }
        sheet.popoverPresentationController?.sourceView = presenter.view
        presenter.present(sheet, animated: true)
        return true
    }
}
