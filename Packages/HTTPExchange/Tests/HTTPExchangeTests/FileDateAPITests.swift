import Foundation
import Testing

/// Reads the app's sources. It lives here because a simulator test cannot read the checkout.
@Suite struct FileDateAPITests {
    /// File date APIs need a declared reason in the privacy manifests, which declare none.
    @Test func noFileTimestampAPIsInApp() throws {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let banned = ["modificationDate", "contentModificationDate", "creationDate", "fileModificationDate"]
        var checked = 0
        for folder in ["mDNSShark", "PacketTunnel", "mDNSSharkWidgets", "Packages"] {
            let files = try #require(FileManager.default.enumerator(at: root.appendingPathComponent(folder), includingPropertiesForKeys: nil))
            for case let file as URL in files {
                if [".build", "Tests"].contains(file.lastPathComponent) { files.skipDescendants(); continue }
                guard file.pathExtension == "swift" else { continue }
                let text = try String(contentsOf: file, encoding: .utf8)
                checked += 1
                for name in banned where text.contains(name) { Issue.record("\(file.lastPathComponent) uses \(name)") }
            }
        }
        #expect(checked > 100)
    }
}
