// mDNSShark/Shared/ExportFile.swift
import Foundation

/// Temporary files for user-started shares, named so that a leftover one can be found and removed later.
enum ExportFile {
    /// Exports stay encrypted while the phone is locked.
    static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtection]

    /// "mDNSShark-<kind>-yyyy-MM-dd-HHmmss".
    static func stem(kind: String, now: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd-HHmmss"
        return prefix(kind) + formatter.string(from: now)
    }

    static func write(_ data: Data, kind: String, ext: String, now: Date = Date(),
                      directory: URL = FileManager.default.temporaryDirectory) throws -> URL {
        let url = directory.appendingPathComponent("\(stem(kind: kind, now: now)).\(ext)")
        try data.write(to: url, options: writeOptions)
        return url
    }

    /// Writes the file in pieces: `body` gets the function that appends one. A failed file is removed.
    static func write(kind: String, ext: String, now: Date = Date(), directory: URL = FileManager.default.temporaryDirectory,
                      body: (_ append: @escaping (Data) throws -> Void) throws -> Void) throws -> URL {
        let url = try write(Data(), kind: kind, ext: ext, now: now, directory: directory)
        do {
            let handle = try FileHandle(forWritingTo: url)
            defer { try? handle.close() }
            try body { try handle.write(contentsOf: $0) }
        } catch {
            try? FileManager.default.removeItem(at: url)
            throw error
        }
        return url
    }

    /// Removes exports of this kind that a share never cleaned up, for example when the app was closed mid-share.
    @discardableResult
    static func purgeStale(kind: String, directory: URL = FileManager.default.temporaryDirectory) -> Int {
        let fm = FileManager.default
        let prefix = prefix(kind)
        let names = (try? fm.contentsOfDirectory(atPath: directory.path)) ?? []
        // The date must follow at once, so "devices" never matches a kind such as "devices-old".
        return names.filter { $0.hasPrefix(prefix) && $0.dropFirst(prefix.count).first?.isNumber == true }
            .filter { (try? fm.removeItem(at: directory.appendingPathComponent($0))) != nil }
            .count
    }

    /// Removes every leftover export with this extension, for kinds named after a host.
    @discardableResult
    static func purgeStale(ext: String, directory: URL = FileManager.default.temporaryDirectory) -> Int {
        let fm = FileManager.default
        let names = (try? fm.contentsOfDirectory(atPath: directory.path)) ?? []
        return names.filter { $0.hasPrefix("mDNSShark-") && $0.hasSuffix(".\(ext)") }
            .filter { (try? fm.removeItem(at: directory.appendingPathComponent($0))) != nil }
            .count
    }

    private static func prefix(_ kind: String) -> String { "mDNSShark-\(kind)-" }

    /// Quotes a text cell when it holds a delimiter, and puts a single quote before one a spreadsheet would run as a formula.
    static func csvField(_ value: String) -> String {
        var text = value
        // The wide forms count as well: spreadsheets set to East Asian languages accept them.
        if let first = text.unicodeScalars.first, "=+-@\t\r\n＝＋－＠".unicodeScalars.contains(first) {
            text = "'" + text
        }
        if text.contains(where: { $0 == "," || $0 == "\"" || $0 == "\r" || $0 == "\n" || $0 == "\r\n" }) {
            return "\"" + text.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        return text
    }
}
