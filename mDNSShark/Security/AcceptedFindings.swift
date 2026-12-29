// mDNSShark/Security/AcceptedFindings.swift
import Foundation

/// Findings the user accepted, such as SSH on a server they run on purpose. Kept per saved device, port and title,
/// so another port or another rule on the same device still reports.
struct AcceptedFindings: Equatable {
    static let storageKey = "acceptedFindings"

    private(set) var dates: [String: Date]

    init(defaults: UserDefaults) { dates = defaults.dictionary(forKey: Self.storageKey) as? [String: Date] ?? [:] }

    static func key(record: UUID, port: Int, title: String) -> String { "\(record.uuidString)|\(port)|\(title)" }

    func date(_ key: String?) -> Date? { key.flatMap { dates[$0] } }

    mutating func set(_ date: Date?, for key: String, in defaults: UserDefaults) {
        dates[key] = date
        defaults.set(dates, forKey: Self.storageKey)
    }

    mutating func removeAll(in defaults: UserDefaults) {
        dates = [:]
        defaults.removeObject(forKey: Self.storageKey)
    }
}
