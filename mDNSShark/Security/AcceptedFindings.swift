// mDNSShark/Security/AcceptedFindings.swift
import Foundation

/// Findings the user accepted, such as SSH on a server they run on purpose. Kept per saved device, port and title,
/// so another port or another rule on the same device still reports.
struct AcceptedFindings: Equatable {
    static let storageKey = "acceptedFindings"
    /// The same store under another key holds when each finding was first seen.
    static let firstSeenKey = "findingFirstSeen"

    private let storageKey: String
    private(set) var dates: [String: Date]

    init(defaults: UserDefaults, storageKey: String = Self.storageKey) {
        self.storageKey = storageKey
        dates = defaults.dictionary(forKey: storageKey) as? [String: Date] ?? [:]
    }

    /// Records the keys that have no date yet, with one write at most.
    mutating func addMissing(_ keys: [String], date: Date, in defaults: UserDefaults) {
        let missing = keys.filter { dates[$0] == nil }
        guard !missing.isEmpty else { return }
        for key in missing { dates[key] = date }
        defaults.set(dates, forKey: storageKey)
    }

    static func key(record: UUID, port: Int, title: String) -> String { "\(record.uuidString)|\(port)|\(title)" }

    func date(_ key: String?) -> Date? { key.flatMap { dates[$0] } }

    mutating func set(_ date: Date?, for key: String, in defaults: UserDefaults) {
        dates[key] = date
        defaults.set(dates, forKey: storageKey)
    }

    /// Moves what was accepted on records that were folded into another one to that record.
    mutating func follow(_ absorbed: [UUID: UUID], in defaults: UserDefaults) {
        let moved = Dictionary(dates.map { key, date -> (String, Date) in
            let record = String(key.prefix(36))
            return (UUID(uuidString: record).flatMap { absorbed[$0] }.map { $0.uuidString + key.dropFirst(36) } ?? key, date)
        }, uniquingKeysWith: min)
        guard moved != dates else { return }
        dates = moved
        defaults.set(dates, forKey: storageKey)
    }

    mutating func removeAll(in defaults: UserDefaults) {
        dates = [:]
        defaults.removeObject(forKey: storageKey)
    }
}
