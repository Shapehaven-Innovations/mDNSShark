// PacketTunnel/CaptureFileProtection.swift
// Shared into the mDNSShark target (pbxproj exception set) so CaptureFileProtectionTests can reach it.
import Foundation
import HTTPExchange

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

    // MARK: - exchanges.log

    static let exchangesRetention: TimeInterval = 7 * 24 * 3600

    static func exchangesLogURL(in container: URL) -> URL {
        container.appendingPathComponent("exchanges.log")
    }

    /// The capture's start from capture-meta.json, else the first recorded exchange, else nil.
    /// Never a file date: those APIs need a privacy manifest reason the app does not declare.
    static func captureStart(in container: URL) -> Date? {
        if let data = try? Data(contentsOf: container.appendingPathComponent("capture-meta.json")),
           let meta = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let text = meta["captureStart"] as? String,
           let start = ISO8601DateFormatter().date(from: text) {
            return start
        }
        return firstExchangeDate(in: container)
    }

    /// Deletes exchanges.log when its capture started longer ago than the retention; the other capture files never expire.
    @discardableResult
    static func purgeExpiredExchanges(in container: URL, now: Date = Date()) -> Bool {
        let url = exchangesLogURL(in: container)
        guard FileManager.default.fileExists(atPath: url.path), let start = captureStart(in: container),
              now.timeIntervalSince(start) > exchangesRetention else { return false }
        return (try? FileManager.default.removeItem(at: url)) != nil
    }

    private static func firstExchangeDate(in container: URL) -> Date? {
        guard let handle = try? FileHandle(forReadingFrom: exchangesLogURL(in: container)) else { return nil }
        defer { try? handle.close() }
        // Larger than any one record: two capped bodies in base64 plus their heads.
        guard let head = try? handle.read(upToCount: 2 << 20), let lineEnd = head.firstIndex(of: 10) else { return nil }
        return ExchangeLineCoding.decode(head[...lineEnd]).records.first?.startedAt
    }
}
