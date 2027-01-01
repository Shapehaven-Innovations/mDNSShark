import Foundation

/// Loads a `prefix<TAB>vendor` text table and answers manufacturer-by-MAC queries. IEEE sells blocks of 24, 28 and 36 bits, so a
/// prefix has 6, 7 or 9 hex digits. Pure: no I/O and no bundle access, so it is testable without touching disk.
public struct OUIDataset {
    private let table: [String: String]
    /// Smallest block first: it names the company, the 24 bit block around it only "IEEE Registration Authority".
    private static let lengths = [9, 7, 6]

    public init(text: String) {
        self.table = Self.parse(text)
    }

    public static func parse(_ text: String) -> [String: String] {
        var result: [String: String] = [:]
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: "\t", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let prefix = Self.normalize(String(parts[0]))
            guard Self.lengths.contains(prefix.count) else { continue }
            result[prefix] = String(parts[1])
        }
        return result
    }

    /// Nil for 00:00:00: the registry lists it as Xerox, but in practice it is an unset or made-up address.
    /// Takes a whole MAC address or its first part; the small blocks need the whole address.
    public func manufacturer(for mac: String) -> String? {
        let digits = Self.normalize(mac)
        guard !digits.hasPrefix("000000") else { return nil }
        return Self.lengths.lazy.filter { $0 <= digits.count }.compactMap { table[String(digits.prefix($0))] }.first
    }

    private static func normalize(_ raw: String) -> String {
        raw.lowercased().filter { $0.isHexDigit }.prefix(12).description
    }
}
