// mDNSShark/Requests/RequestFiles.swift
import Foundation

/// The request tester's files. They can hold passwords, so they are unreadable while the phone is locked and stay out of backups.
/// `update` is the only way to write, so a file that could not be read is never replaced.
enum RequestFiles {
    enum Contents<Value> {
        case value(Value)
        case missing
        /// Present but locked or otherwise closed to the app. Try again later.
        case unreadable(any Error)
        /// Readable, but not in a form this version understands.
        case damaged
    }

    static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtection]

    static var directory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("Requests", isDirectory: true)
    }

    static func read<Value: Decodable>(_ type: Value.Type, from url: URL) -> Contents<Value> {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch CocoaError.fileReadNoSuchFile {
            return .missing
        } catch {
            return .unreadable(error)
        }
        return (try? JSONDecoder().decode(type, from: data)).map(Contents.value) ?? .damaged
    }

    /// Changes what is on disk now, starting from `initial` when there is no file, and returns the result.
    /// Throws without writing when the file is unreadable; a damaged one is first moved aside to `damagedCopy(of:)`.
    @discardableResult
    static func update<Value: Codable>(_ url: URL, initial: Value, _ change: (inout Value) -> Void) throws -> Value {
        var value = initial
        let contents = read(Value.self, from: url)
        switch contents {
        case .value(let stored): value = stored
        case .unreadable(let error): throw error
        case .missing, .damaged: break
        }
        change(&value)
        let data = try JSONEncoder().encode(value)
        let folder = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try excludeFromBackup(folder)
        if case .damaged = contents {
            try? FileManager.default.removeItem(at: damagedCopy(of: url))
            try FileManager.default.moveItem(at: url, to: damagedCopy(of: url))
        }
        try data.write(to: url, options: writeOptions)
        return value
    }

    static func damagedCopy(of url: URL) -> URL { url.appendingPathExtension("damaged") }

    /// Set on the directory because an atomic write replaces the file and would lose the flag.
    private static func excludeFromBackup(_ directory: URL) throws {
        var directory = directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
    }
}
