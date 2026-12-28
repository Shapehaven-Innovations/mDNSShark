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
    /// The file's size at the last read. An unchanged file is not read again, also when its rows belong to an older capture.
    private var readSize: UInt64?
    /// How often the file was parsed, for tests.
    private(set) var reads = 0
    /// Changes on `clear`, so a read started before it never publishes.
    private var generation = 0

    init(container: URL) {
        self.container = container
        fileURL = CaptureFileProtection.exchangesLogURL(in: container)
    }

    func clear() {
        generation += 1
        offset = 0
        readSize = nil
        rows = []
    }

    /// Adds the complete lines written since the last call.
    func readNew() async {
        let url = fileURL
        let before = generation
        guard let size = await Task.detached(priority: .userInitiated, operation: { Self.size(of: url) }).value,
              before == generation, size != readSize else { return }
        // Lines already read are only gone when a new capture replaced the file; a full disk cuts back just an unfinished line.
        if size < offset { clear() }
        readSize = size
        reads += 1
        let started = generation, from = offset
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
    /// Nil when its line is gone, for example after Delete Capture.
    func full(_ row: Row) async -> HTTPExchangeRecord? {
        let url = fileURL
        return await Task.detached(priority: .userInitiated) {
            guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
            defer { try? handle.close() }
            return Self.record(of: row, in: handle)
        }.value
    }

    /// Writes a HAR one record at a time, so a large capture never sits in memory.
    /// Nil when the file could not be written or a row's line is gone, so a share never holds fewer requests than it said.
    func writeHAR(_ rows: [Row], detail: HARDetail, version: String, kind: String,
                  directory: URL = FileManager.default.temporaryDirectory) async -> URL? {
        let url = fileURL
        return await Task.detached(priority: .userInitiated) {
            try? ExportFile.write(kind: kind, ext: "har", directory: directory) { output in
                var writer = try HARStreamWriter(detail: detail, creatorVersion: version, bodyText: ExchangeActions.bodyText, output: output)
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                for row in rows {
                    try autoreleasepool {
                        guard let record = Self.record(of: row, in: handle) else { throw CocoaError(.fileReadCorruptFile) }
                        try writer.append(record)
                    }
                }
                try writer.finish()
            }
        }.value
    }

    private nonisolated static func record(of row: Row, in handle: FileHandle) -> HTTPExchangeRecord? {
        guard (try? handle.seek(toOffset: row.offset)) != nil, let line = try? handle.read(upToCount: row.length) else { return nil }
        return ExchangeLineCoding.decode(line).records.first { $0.id == row.id }
    }

    private nonisolated static func size(of url: URL) -> UInt64? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        return try? handle.seekToEnd()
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
