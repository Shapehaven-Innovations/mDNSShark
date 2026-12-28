// mDNSShark/Packets/ExchangeStore.swift
import Foundation
import HTTPExchange

/// The current capture's requests and responses from exchanges.log. Bodies stay in the file until one is opened,
/// because thousands of them would not fit in memory.
@MainActor
final class ExchangeStore: ObservableObject {
    struct Row: Identifiable, Sendable {
        /// Without bodies.
        let record: HTTPExchangeRecord
        let model: ExchangeRowModel
        /// What the search field looks through.
        let index: String
        let offset: UInt64
        let length: Int

        var id: UUID { record.id }
    }

    @Published private(set) var rows: [Row] = []

    private let container: URL
    private let fileURL: URL
    private var offset: UInt64 = 0
    /// Changes on `clear`, so a read started before it never publishes.
    private var generation = 0

    init(container: URL) {
        self.container = container
        fileURL = CaptureFileProtection.exchangesLogURL(in: container)
    }

    func clear() {
        generation += 1
        offset = 0
        rows = []
    }

    /// Adds the complete lines written since the last call.
    func readNew() async {
        let started = generation, from = offset, url = fileURL
        let container = rows.isEmpty ? container : nil
        let (new, end) = await Task.detached(priority: .userInitiated) { () -> ([Row], UInt64) in
            let (rows, end) = Self.read(url, from: from)
            // Checked once per capture: rows of an older one must not show beside this capture's packets.
            if let container, let first = rows.first, let start = CaptureFileProtection.captureStart(in: container),
               !Self.belongs(first.record, toCaptureFrom: start) { return ([], from) }
            return (rows, end)
        }.value
        guard started == generation else { return }
        offset = end
        if !new.isEmpty { rows += new }
    }

    /// The record with its bodies, read again from the file.
    func full(_ row: Row) async -> HTTPExchangeRecord? {
        await full([row]).first
    }

    /// Records whose lines are gone, for example after Delete Capture, are left out.
    func full(_ rows: [Row]) async -> [HTTPExchangeRecord] {
        let url = fileURL
        return await Task.detached(priority: .userInitiated) {
            guard let handle = try? FileHandle(forReadingFrom: url) else { return [] }
            defer { try? handle.close() }
            return rows.compactMap { row in
                autoreleasepool {
                    guard (try? handle.seek(toOffset: row.offset)) != nil, let line = try? handle.read(upToCount: row.length) else { return nil }
                    return ExchangeLineCoding.decode(line).records.first { $0.id == row.id }
                }
            }
        }.value
    }

    /// The metadata has whole seconds, so a record from the same second counts.
    nonisolated static func belongs(_ first: HTTPExchangeRecord, toCaptureFrom start: Date) -> Bool {
        first.startedAt.timeIntervalSince(start) > -1
    }

    private nonisolated static func read(_ url: URL, from offset: UInt64) -> ([Row], UInt64) {
        var rows: [Row] = []
        let end = LineFile.read(url, from: offset) { line, place in
            guard var record = ExchangeLineCoding.decode(line).records.first else { return }
            record.request?.body = nil
            record.response?.body = nil
            rows.append(Row(record: record, model: ExchangeRowModel(record: record),
                            index: ExchangeSearch.indexText(for: record, bodyText: nil), offset: place, length: line.count))
        }
        return (rows, end)
    }
}
