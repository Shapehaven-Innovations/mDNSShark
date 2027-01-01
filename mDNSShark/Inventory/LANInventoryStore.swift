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
    /// True after a background write failed, so the next save writes even when nothing changed.
    private(set) var needsSave = false
    private let backgroundTasks: any BackgroundTaskAsserting
    private let file: SavedFile
    /// Serial and shared, so every read and write of a file happens in the order it was asked for.
    nonisolated private static let writer = DispatchQueue(label: "com.mDNSShark.savedDevices", qos: .utility)

    init(fileURL: URL, backgroundTasks: (any BackgroundTaskAsserting)? = nil) {
        self.fileURL = fileURL
        self.backgroundTasks = backgroundTasks ?? UIApplicationBackgroundTasks(name: "SaveDevices")
        file = SavedFile(url: fileURL)
    }

    /// Returns once every save so far is on disk or has failed.
    nonisolated static func finishWrites() { writer.sync {} }

    static func appSupport() -> LANInventoryStore {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return LANInventoryStore(fileURL: base.appendingPathComponent("LAN/devices.json"))
    }

    /// Reads after the saves before it have ended.
    func load() {
        needsSave = false
        (records, unavailable) = Self.writer.sync { file.load() }
    }

    /// Writes, then publishes, and waits for it: a failed change by the user leaves the list as it was and is shown.
    func replace(with next: [LANRecord]) throws {
        guard isWritable else { throw StoreError.unavailable }
        try Self.writer.sync { try file.write(next) }
        records = next
        needsSave = false
    }

    /// Publishes at once and writes off the main thread, after the saves before it. The app is held awake until the write has ended,
    /// then `completion` gets its error.
    func save(_ next: [LANRecord], completion: @escaping @MainActor ((any Error)?) -> Void = { _ in }) throws {
        guard isWritable else { throw StoreError.unavailable }
        records = next
        needsSave = false
        let hold = WriteHold(backgroundTasks)
        Self.writer.async { [file] in
            var failure: (any Error)?
            do { try file.write(next) } catch { failure = error }
            DispatchQueue.main.async { [failure] in
                MainActor.assumeIsolated {
                    if failure != nil { self.needsSave = true }
                    hold.end()
                    completion(failure)
                }
            }
        }
    }

    func remove(id: UUID) throws {
        guard records.contains(where: { $0.id == id }) else { return }
        try replace(with: LANMatcher.repairGroups(records.filter { $0.id != id }))
    }

    /// Removes the file and every `devices.corrupt-*` copy beside it, then starts empty and writable. Throws if a file cannot be removed.
    func deleteAll() throws {
        try Self.writer.sync { try file.delete() }
        records = []
        unavailable = nil
        needsSave = false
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
}

/// One background task for one write; also ended when the system's time runs out.
@MainActor
private final class WriteHold {
    private let tasks: any BackgroundTaskAsserting
    private var token: BackgroundTaskToken?

    init(_ tasks: any BackgroundTaskAsserting) {
        self.tasks = tasks
        token = tasks.begin { [weak self] in self?.end() }
    }

    func end() {
        guard let token else { return }
        self.token = nil
        tasks.end(token)
    }
}

/// The file itself and what is known of it. Used only on the writer queue.
private final class SavedFile: @unchecked Sendable {
    private let fileURL: URL
    /// The file as read, when some entries could not be decoded; copied aside before the first write drops them.
    private var partialOriginal: Data?
    private var lastWritten: Data?

    init(url: URL) { fileURL = url }

    /// A missing file leaves the list empty; a corrupt one is moved aside; an unreadable or newer one blocks writes.
    func load() -> ([LANRecord], LANInventoryStore.Unavailable?) {
        partialOriginal = nil
        lastWritten = nil
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return ([], nil) }
        guard let data = try? Data(contentsOf: fileURL) else { return ([], .unreadable) }
        func quarantine() -> ([LANRecord], LANInventoryStore.Unavailable?) {
            guard let aside = LANJSON.corruptCopyURL(for: fileURL),
                  (try? FileManager.default.moveItem(at: fileURL, to: aside)) != nil else { return ([], .unreadable) }
            return ([], nil)
        }
        // The schema alone decides first, so a newer file is never judged by this version's envelope keys.
        guard let head = try? JSONDecoder().decode(LANJSON.SchemaOnly.self, from: data) else { return quarantine() }
        if head.schema > LANInventoryStore.schemaVersion { return ([], .newerSchema) }
        guard let lenient = try? LANInventoryStore.decodeLenient(data) else { return quarantine() }
        lastWritten = data
        if lenient.skipped > 0 { partialOriginal = data }
        return (LANMatcher.repairGroups(lenient.records), nil)
    }

    func write(_ records: [LANRecord]) throws {
        let data = try LANInventoryStore.encode(records)
        guard data != lastWritten || !FileManager.default.fileExists(atPath: fileURL.path) else { return }
        try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        if let original = partialOriginal, let aside = LANJSON.corruptCopyURL(for: fileURL) {
            try original.write(to: aside, options: .atomic)
            partialOriginal = nil
        }
        try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        lastWritten = data
    }

    func delete() throws {
        try LANJSON.removeWithCorruptCopies(fileURL)
        partialOriginal = nil
        lastWritten = nil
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
