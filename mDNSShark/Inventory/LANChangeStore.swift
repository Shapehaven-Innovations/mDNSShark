import Foundation
import os

/// The change history file beside the saved devices. A file from a newer version, or one that cannot be read, is never overwritten.
@MainActor
final class LANChangeStore {
    nonisolated static let schemaVersion = 1
    static let maxEntries = 60
    /// Older scans that found a change stay longer, so quiet scans do not push a change out of the history.
    static let maxOlderChanges = 100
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
    /// Serial, so the file is read first and then written in the order the changes were made.
    let writer = DispatchQueue(label: "com.mDNSShark.changeHistory", qos: .utility)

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

    // MARK: loading

    private struct Loaded {
        var entries: [LANScanEntry] = []
        var unavailable: LANInventoryStore.Unavailable?
    }

    /// Carries the result from the writer queue. It is written there and read only after that block has run.
    private final class LoadBox: @unchecked Sendable { var loaded = Loaded() }

    /// The load under way, nil once its result is in `entries` or was made void by `deleteAll`.
    private var loading: LoadBox?
    private var onLoad: (() -> Void)?
    var isLoaded: Bool { loading == nil }

    /// Reads the file off the main thread, then calls `onLoad`. Changes made before that wait for it.
    func startLoading(onLoad: @escaping () -> Void = {}) {
        let box = LoadBox()
        loading = box
        self.onLoad = onLoad
        writer.async(qos: .userInitiated) { [fileURL, weak self] in
            box.loaded = Self.read(fileURL)
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.adopt(box) } }
        }
    }

    /// Waits for a load under way, so that no change is based on an empty history.
    func finishLoading() {
        guard let box = loading else { return }
        flush()
        adopt(box)
    }

    func load() {
        startLoading()
        finishLoading()
    }

    private func adopt(_ box: LoadBox) {
        guard loading === box else { return }
        entries = box.loaded.entries
        unavailable = box.loaded.unavailable
        lastLive = nil
        loadEnded()
    }

    private func loadEnded() {
        loading = nil
        revision += 1
        let done = onLoad
        onLoad = nil
        done?()
    }

    /// A missing file means no history; a corrupt one is moved aside; an unreadable or newer one blocks writes.
    nonisolated private static func read(_ fileURL: URL) -> Loaded {
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return Loaded() }
        guard let data = try? Data(contentsOf: fileURL) else { return Loaded(unavailable: .unreadable) }
        if let head = try? JSONDecoder().decode(LANJSON.SchemaOnly.self, from: data) {
            guard head.schema <= schemaVersion else { return Loaded(unavailable: .newerSchema) }
            if let envelope = try? LANJSON.decoder().decode(LenientEnvelope.self, from: data) {
                return Loaded(entries: envelope.scans.compactMap(\.entry).sorted { $0.startedAt < $1.startedAt })
            }
        }
        guard let aside = LANJSON.corruptCopyURL(for: fileURL), (try? FileManager.default.moveItem(at: fileURL, to: aside)) != nil else {
            return Loaded(unavailable: .unreadable)
        }
        return Loaded()
    }

    /// Adds a scan, or replaces the stored one with the same start, and forgets records that are not in `live`.
    func upsert(_ entry: LANScanEntry, keeping live: Set<UUID>) throws {
        finishLoading()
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

    /// Gives the history of records that were folded into another one to that record.
    func remap(_ absorbed: [UUID: UUID]) throws {
        finishLoading()
        guard isWritable else { throw LANInventoryStore.StoreError.unavailable }
        var next = entries
        for index in next.indices { next[index].remapRecords(absorbed) }
        if next != entries { commit(next) }
    }

    func remove(recordID: UUID) throws {
        finishLoading()
        guard isWritable else { throw LANInventoryStore.StoreError.unavailable }
        var next = entries
        for index in next.indices { next[index].filterRecords { $0 != recordID } }
        commit(next)
    }

    /// Waits for a load and writes under way, and drops what that load read, so nothing can bring the history back.
    func deleteAll() throws {
        try writer.sync { try LANJSON.removeWithCorruptCopies(fileURL) }
        entries = []
        lastLive = nil
        unavailable = nil
        loadEnded()
    }

    /// Returns once every write so far is on disk.
    func flush() { writer.sync {} }

    private static func bounded(_ entries: [LANScanEntry]) -> [LANScanEntry] {
        let older = entries.dropLast(maxEntries).filter { !$0.events.isEmpty }.suffix(maxOlderChanges)
        var next = Array(older) + entries.suffix(maxEntries)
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
