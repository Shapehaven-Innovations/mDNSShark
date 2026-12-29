// mDNSShark/Requests/RequestFiles.swift
import Foundation

/// The request tester's files. They can hold passwords, so they are unreadable while the phone is locked and stay out of backups.
enum RequestFiles {
    static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtection]

    static var directory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("Requests", isDirectory: true)
    }

    static func write(_ value: some Encodable, to url: URL) throws {
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try excludeFromBackup(directory)
        try JSONEncoder().encode(value).write(to: url, options: writeOptions)
    }

    /// Nil when the file is missing, unreadable or damaged.
    static func read<T: Decodable>(_ type: T.Type, from url: URL) -> T? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }

    /// Set on the directory because an atomic write replaces the file and would lose the flag.
    static func excludeFromBackup(_ directory: URL) throws {
        var directory = directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
    }
}
