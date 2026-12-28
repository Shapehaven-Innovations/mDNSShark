import Testing
import UIKit
@testable import mDNSShark

@MainActor
@Suite("A share waits for a closing alert and never leaves its file behind", .serialized)
struct SharePresenterTests {
    private func window() throws -> UIWindow {
        let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .normal + 1
        window.rootViewController = UIViewController()
        window.makeKeyAndVisible()
        return window
    }

    private func file() throws -> URL { try ExportFile.write(Data("x".utf8), kind: "test-\(UUID().uuidString)", ext: "har") }

    private func waitUntil(_ condition: () -> Bool) async -> Bool {
        for _ in 0..<100 {
            if condition() { return true }
            try? await Task.sleep(for: .milliseconds(50))
        }
        return false
    }

    @Test func opensAfterTheAlertHasClosedAndRemovesTheFileWhenItCloses() async throws {
        let window = try window(), file = try file()
        defer { window.isHidden = true }
        let root = try #require(window.rootViewController)
        let alert = UIAlertController(title: "Export HAR", message: nil, preferredStyle: .alert)
        await withCheckedContinuation { done in root.present(alert, animated: true) { done.resume() } }
        alert.dismiss(animated: true)
        let share = Task { await SharePresenter.share([file], removing: [file]) }
        #expect(await waitUntil { root.presentedViewController is UIActivityViewController })
        #expect(FileManager.default.fileExists(atPath: file.path))
        try await Task.sleep(for: .milliseconds(700))
        // Closed without a choice, as a deep link does; UIKit then calls no completion handler.
        root.dismiss(animated: false)
        #expect(await share.value == .cancelled)
        #expect(!FileManager.default.fileExists(atPath: file.path))
    }

    @Test func removesTheFileWhenTheSheetCannotOpen() async throws {
        let window = try window(), file = try file()
        defer { window.isHidden = true }
        let root = try #require(window.rootViewController)
        root.present(UIAlertController(title: "Stays open", message: nil, preferredStyle: .alert), animated: false)
        #expect(await SharePresenter.share([file], removing: [file]) == .notShown)
        #expect(!FileManager.default.fileExists(atPath: file.path))
    }

    @Test func leftoverRequestExportsArePurged() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let har = try ExportFile.write(Data(), kind: "api.example.com", ext: "har", directory: folder)
        let csv = try ExportFile.write(Data(), kind: "devices", ext: "csv", directory: folder)
        #expect(ExportFile.purgeStale(ext: "har", directory: folder) == 1)
        #expect(!FileManager.default.fileExists(atPath: har.path) && FileManager.default.fileExists(atPath: csv.path))
    }
}
