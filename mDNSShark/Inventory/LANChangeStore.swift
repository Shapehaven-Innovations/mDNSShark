import Foundation

/// The change history file beside the saved devices. A file from a newer version, or one that cannot be read, is never overwritten.
@MainActor
final class LANChangeStore {
    nonisolated static let schemaVersion = 1
    static let maxEntries = 60
    static let maxEvents = 2000

    let fileURL: URL
    /// Oldest first.
    private(set) var entries: [LANScanEntry] = []
    private(set) var isWritable = true

    init(fileURL: URL) { self.fileURL = fileURL }

    private struct Envelope: Encodable {
        var schema: Int
        var scans: [LANScanEntry]
    }

    private struct LenientEnvelope: Decodable {
        var scans: [Lenient]
    }

    private struct Lenient: Decodable {
        let entry: LANScanEntry?
        init(from decoder: Decoder) throws { entry = try? LANScanEntry(from: decoder) }
    }

    /// A missing file means no history; a corrupt one is moved aside; an unreadable or newer one blocks writes.
    func load() {
        entries = []
        isWritable = true
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return }
        guard let data = try? Data(contentsOf: fileURL) else {
            isWritable = false
            return
        }
        if let head = try? JSONDecoder().decode(LANJSON.SchemaOnly.self, from: data) {
            guard head.schema <= Self.schemaVersion else {
                isWritable = false
                return
            }
            if let envelope = try? LANJSON.decoder().decode(LenientEnvelope.self, from: data) {
                entries = envelope.scans.compactMap(\.entry).sorted { $0.startedAt < $1.startedAt }
                return
            }
        }
        guard let aside = LANJSON.corruptCopyURL(for: fileURL), (try? FileManager.default.moveItem(at: fileURL, to: aside)) != nil else {
            isWritable = false
            return
        }
    }

    /// Adds a scan, or replaces the stored one with the same start, and forgets records that are not in `live`.
    func upsert(_ entry: LANScanEntry, keeping live: Set<UUID>) throws {
        var next = entries
        if let index = next.firstIndex(where: { $0.startedAt == entry.startedAt }) {
            var same = next[index]
            same.updatedAt = entry.updatedAt
            if same != entry { next[index] = entry }
        } else {
            next.append(entry)
            next.sort { $0.startedAt < $1.startedAt }
        }
        for index in next.indices { next[index].filterRecords(live.contains) }
        try commit(Self.bounded(next))
    }

    func remove(recordID: UUID) throws {
        var next = entries
        for index in next.indices { next[index].filterRecords { $0 != recordID } }
        try commit(next)
    }

    func deleteAll() throws {
        try LANJSON.removeWithCorruptCopies(fileURL)
        entries = []
        isWritable = true
    }

    private static func bounded(_ entries: [LANScanEntry]) -> [LANScanEntry] {
        var next = Array(entries.suffix(maxEntries))
        var excess = next.reduce(0) { $0 + $1.events.count } - maxEvents
        for index in next.indices where excess > 0 {
            let dropped = min(excess, next[index].events.count)
            next[index].events.removeFirst(dropped)
            excess -= dropped
        }
        return next
    }

    /// Writes first, then publishes, so a failed save leaves the history in memory unchanged.
    private func commit(_ next: [LANScanEntry]) throws {
        guard isWritable else { throw LANInventoryStore.StoreError.unavailable }
        guard next != entries else { return }
        let data = try LANJSON.encoder(formatting: [.sortedKeys]).encode(Envelope(schema: Self.schemaVersion, scans: next))
        try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        entries = next
    }
}
