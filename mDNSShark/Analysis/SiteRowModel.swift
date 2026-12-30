// mDNSShark/Analysis/SiteRowModel.swift
import Foundation

/// The texts of one contacted site, for the list row and the detail screen.
struct SiteRowModel: Equatable {
    let title: String
    let symbol: String
    let sourceText: String
    let detailText: String
    let repeatText: String?
    /// The names that share this address, when no single one is known.
    let candidatesText: String?

    init(entry: SiteEntry) {
        title = entry.key
        let bytes = entry.bytesOut + entry.bytesIn
        detailText = [Self.count(entry.connections), Self.size(bytes), "last \(Self.time(entry.lastSeen))"].joined(separator: " · ")
        repeatText = RepeatDetector.period(starts: entry.recentStarts).map(RepeatDetector.text)
        switch entry.nameSource {
        case .sni:
            (symbol, sourceText, candidatesText) = ("globe", "TLS handshake", nil)
        case .dns:
            (symbol, sourceText, candidatesText) = ("globe", "DNS answer", nil)
        case .address(let names):
            symbol = "network"
            sourceText = "Address only"
            // The tunnel stops at four names, so four can mean more.
            let count = names.count >= 4 ? "At least 4" : "\(names.count)"
            candidatesText = names.isEmpty ? nil
                : "\(count) names use this address: \(names.joined(separator: ", "))"
        }
    }

    var accessibilityLabel: String {
        ([title, sourceText, detailText.replacingOccurrences(of: " · ", with: ", ")] + [repeatText, candidatesText].compactMap { $0 })
            .joined(separator: ", ")
    }

    static func count(_ connections: Int) -> String { "\(connections) connection\(connections == 1 ? "" : "s")" }
    /// 24 hours, like the packet list.
    static func time(_ date: Date) -> String { timeFormatter.string(from: date) }
    private static let timeFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()
    static func size(_ bytes: Int64) -> String { bytes.formatted(.byteCount(style: .file, spellsOutZero: false)) }
}
