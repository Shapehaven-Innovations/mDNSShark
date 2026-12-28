// PacketTunnel/CaptureFileProtection.swift
// Shared into the mDNSShark target (pbxproj exception set) so CaptureFileProtectionTests can reach it.
import Foundation

/// Creates capture files the tunnel can keep writing while the phone is locked and that iCloud and Finder backups skip.
enum CaptureFileProtection {
    static let protection: FileProtectionType = .completeUntilFirstUserAuthentication

    /// Creates an empty file, replacing any existing one.
    @discardableResult
    static func create(at url: URL) -> Bool {
        guard FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.protectionKey: protection]) else { return false }
        excludeFromBackup(url)
        return true
    }

    /// An atomic write makes a new file, so the backup exclusion is applied after each one.
    static func writeProtected(_ data: Data, to url: URL) {
        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        excludeFromBackup(url)
    }

    private static func excludeFromBackup(_ url: URL) {
        var url = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    /// Written at tunnel start so a killed extension never leaves the previous session's metadata beside a new pcap (#36).
    /// A memory reading of 0 is kept: it is what iOS returns when it has no limit to report.
    static func provisionalMeta(start: Date, availableMemory: Int) -> [String: Any] {
        ["state": "running", "captureStart": ISO8601DateFormatter().string(from: start), "totalPackets": 0,
         "availableMemoryAtStart": availableMemory]
    }
}
