import Foundation

/// Saved LAN devices in the app's own Application Support, never the App Group.
/// A file that cannot be read, or was written by a newer schema, is never overwritten.
@MainActor
final class LANInventoryStore {
    enum Unavailable: Equatable { case unreadable, newerSchema }
    enum StoreError: Error { case unavailable }
    nonisolated static let schemaVersion = 1

    let fileURL: URL
    private(set) var records: [LANRecord] = []
    /// Set when the file exists but must not be written over; nil when saving is allowed.
    private(set) var unavailable: Unavailable?
    var isWritable: Bool { unavailable == nil }
    /// The file as read, when some entries could not be decoded; copied aside before the first write drops them.
    private var partialOriginal: Data?
    private var lastWritten: Data?

    init(fileURL: URL) { self.fileURL = fileURL }

    static func appSupport() -> LANInventoryStore {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return LANInventoryStore(fileURL: base.appendingPathComponent("LAN/devices.json"))
    }

    /// A missing file leaves the list empty; a corrupt one is moved aside; an unreadable or newer one blocks writes.
    func load() {
        partialOriginal = nil
        lastWritten = nil
        unavailable = nil
        records = []
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return }
        guard let data = try? Data(contentsOf: fileURL) else {
            unavailable = .unreadable
            return
        }
        func quarantine() {
            guard let aside = LANJSON.corruptCopyURL(for: fileURL),
                  (try? FileManager.default.moveItem(at: fileURL, to: aside)) != nil else {
                unavailable = .unreadable
                return
            }
        }
        // The schema alone decides first, so a newer file is never judged by this version's envelope keys.
        guard let head = try? JSONDecoder().decode(LANJSON.SchemaOnly.self, from: data) else { return quarantine() }
        if head.schema > Self.schemaVersion {
            unavailable = .newerSchema
            return
        }
        guard let lenient = try? Self.decodeLenient(data) else { return quarantine() }
        records = LANMatcher.repairGroups(lenient.records)
        lastWritten = data
        if lenient.skipped > 0 { partialOriginal = data }
    }

    func replace(with next: [LANRecord]) throws {
        try commit(next)
    }

    func remove(id: UUID) throws {
        guard records.contains(where: { $0.id == id }) else { return }
        try commit(LANMatcher.repairGroups(records.filter { $0.id != id }))
    }

    /// Removes the file and every `devices.corrupt-*` copy beside it, then starts empty and writable. Throws if a file cannot be removed.
    func deleteAll() throws {
        try LANJSON.removeWithCorruptCopies(fileURL)
        records = []
        unavailable = nil
        partialOriginal = nil
        lastWritten = nil
    }

    private struct Envelope: Encodable {
        var schema: Int
        var devices: [LANRecord]
    }

    nonisolated static func encode(_ records: [LANRecord]) throws -> Data {
        try LANJSON.encoder(formatting: [.sortedKeys, .prettyPrinted]).encode(Envelope(schema: schemaVersion, devices: records))
    }

    private struct LenientEnvelope: Decodable {
        var schema: Int
        var devices: [Lenient]
    }

    private struct Lenient: Decodable {
        let record: LANRecord?
        init(from decoder: Decoder) throws { record = try? LANRecord(from: decoder) }
    }

    /// One bad entry is skipped instead of failing the file; throws only when the envelope itself is unreadable.
    nonisolated static func decodeLenient(_ data: Data) throws -> (records: [LANRecord], skipped: Int, schema: Int) {
        let envelope = try LANJSON.decoder().decode(LenientEnvelope.self, from: data)
        let records = envelope.devices.compactMap(\.record)
        return (records, envelope.devices.count - records.count, envelope.schema)
    }

    /// Writes first, then publishes, so a failed save leaves the in-memory list unchanged.
    private func commit(_ next: [LANRecord]) throws {
        guard isWritable else { throw StoreError.unavailable }
        let data = try Self.encode(next)
        if data != lastWritten || !FileManager.default.fileExists(atPath: fileURL.path) {
            try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            if let original = partialOriginal, let aside = LANJSON.corruptCopyURL(for: fileURL) {
                try original.write(to: aside, options: .atomic)
                partialOriginal = nil
            }
            try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            lastWritten = data
        }
        records = next
    }
}

/// Dates and set-aside copies, shared by the files in the LAN folder.
enum LANJSON {
    struct SchemaOnly: Decodable { var schema: Int }

    /// Shared formatters: ISO8601DateFormatter is documented as thread safe and is never mutated after creation.
    nonisolated(unsafe) private static let fractionalFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    nonisolated(unsafe) private static let wholeSecondFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    static func encoder(formatting: JSONEncoder.OutputFormatting) -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = formatting
        encoder.dateEncodingStrategy = .custom { date, encoder in
            var c = encoder.singleValueContainer()
            try c.encode(fractionalFormatter.string(from: date))
        }
        return encoder
    }

    static func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let text = try decoder.singleValueContainer().decode(String.self)
            if let date = fractionalFormatter.date(from: text) ?? wholeSecondFormatter.date(from: text) { return date }
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Bad date \(text)"))
        }
        return decoder
    }

    private static func corruptStem(_ fileURL: URL) -> String { "\(fileURL.deletingPathExtension().lastPathComponent).corrupt-" }

    /// `<name>.corrupt-<ISO 8601 basic>.json` beside the file, with a counter if that name is taken.
    static func corruptCopyURL(for fileURL: URL) -> URL? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withYear, .withMonth, .withDay, .withTime, .withTimeZone]
        let stem = corruptStem(fileURL) + formatter.string(from: Date())
        let dir = fileURL.deletingLastPathComponent()
        for n in 0..<100 {
            let candidate = dir.appendingPathComponent(n == 0 ? "\(stem).json" : "\(stem)-\(n).json")
            if !FileManager.default.fileExists(atPath: candidate.path) { return candidate }
        }
        return nil
    }

    /// Removes the file and its set-aside copies; throws when one cannot be removed.
    static func removeWithCorruptCopies(_ fileURL: URL) throws {
        let dir = fileURL.deletingLastPathComponent()
        let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        let doomed = names.filter { $0.hasPrefix(corruptStem(fileURL)) }.map { dir.appendingPathComponent($0) } + [fileURL]
        for url in doomed where FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
    }
}
