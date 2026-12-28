import Foundation
import os

/// The change history file beside the saved devices. A file from a newer version, or one that cannot be read, is never overwritten.
@MainActor
final class LANChangeStore {
    nonisolated static let schemaVersion = 1
    static let maxEntries = 60
    static let maxEvents = 2000

    let fileURL: URL
    /// Oldest first.
    private(set) var entries: [LANScanEntry] = []
    /// Grows with every change, so a caller can tell that `entries` changed without comparing them.
    private(set) var revision = 0
    /// Set when the file exists but must not be written over; nil when saving is allowed.
    private(set) var unavailable: LANInventoryStore.Unavailable?
    var isWritable: Bool { unavailable == nil }
    /// The records of the last save; nothing needs pruning while all of them still exist.
    private var lastLive: Set<UUID>?
    /// Serial, so files are written in the order the changes were made.
    private let writer = DispatchQueue(label: "com.mDNSShark.changeHistory", qos: .utility)

    init(fileURL: URL) { self.fileURL = fileURL }

    private struct Envelope: Encodable, @unchecked Sendable {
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
        flush()
        entries = []
        revision += 1
        lastLive = nil
        unavailable = nil
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return }
        guard let data = try? Data(contentsOf: fileURL) else {
            unavailable = .unreadable
            return
        }
        if let head = try? JSONDecoder().decode(LANJSON.SchemaOnly.self, from: data) {
            guard head.schema <= Self.schemaVersion else {
                unavailable = .newerSchema
                return
            }
            if let envelope = try? LANJSON.decoder().decode(LenientEnvelope.self, from: data) {
                entries = envelope.scans.compactMap(\.entry).sorted { $0.startedAt < $1.startedAt }
                return
            }
        }
        guard let aside = LANJSON.corruptCopyURL(for: fileURL), (try? FileManager.default.moveItem(at: fileURL, to: aside)) != nil else {
            unavailable = .unreadable
            return
        }
    }

    /// Adds a scan, or replaces the stored one with the same start, and forgets records that are not in `live`.
    func upsert(_ entry: LANScanEntry, keeping live: Set<UUID>) throws {
        guard isWritable else { throw LANInventoryStore.StoreError.unavailable }
        var next = entries
        var changed = false
        if let index = next.lastIndex(where: { $0.startedAt == entry.startedAt }) {
            var same = next[index]
            same.updatedAt = entry.updatedAt
            if same != entry {
                next[index] = entry
                changed = true
            }
        } else {
            next.append(entry)
            next.sort { $0.startedAt < $1.startedAt }
            changed = true
        }
        if lastLive?.isSubset(of: live) != true {
            for index in next.indices { next[index].filterRecords(live.contains) }
            changed = true
        }
        lastLive = live
        if changed { commit(Self.bounded(next)) }
    }

    func remove(recordID: UUID) throws {
        guard isWritable else { throw LANInventoryStore.StoreError.unavailable }
        var next = entries
        for index in next.indices { next[index].filterRecords { $0 != recordID } }
        commit(next)
    }

    /// Waits for writes under way, so none of them can bring the file back.
    func deleteAll() throws {
        try writer.sync { try LANJSON.removeWithCorruptCopies(fileURL) }
        entries = []
        revision += 1
        lastLive = nil
        unavailable = nil
    }

    /// Returns once every write so far is on disk.
    func flush() { writer.sync {} }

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

    /// Publishes at once and writes off the main thread, where encoding a long history would stall the screen.
    /// Each file holds the whole history, so a write that fails is made good by the next one.
    private func commit(_ next: [LANScanEntry]) {
        entries = next
        revision += 1
        let envelope = Envelope(schema: Self.schemaVersion, scans: next)
        writer.async { [fileURL] in
            do {
                let data = try LANJSON.encoder(formatting: [.sortedKeys]).encode(envelope)
                try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            } catch {
                Logger(subsystem: "com.mDNSShark", category: "LANInventory")
                    .error("Change history write failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }
}
