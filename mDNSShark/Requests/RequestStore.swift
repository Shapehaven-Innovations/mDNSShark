// mDNSShark/Requests/RequestStore.swift
import Foundation
import os

/// One file of the request tester, with the changes that could not be written yet, for example because the phone was locked.
struct RequestFile<Value: Codable> {
    private(set) var value: Value
    private let url: URL
    private let initial: Value
    /// False for a file whose contents must not outlive their expiry in a copy nobody sees.
    private let keepsDamagedCopy: Bool
    private var pending: [(inout Value) -> Void] = []
    /// False while the file exists but cannot be read, so `value` may lack what it holds.
    private var isLoaded = false

    init(_ url: URL, initial: Value, keepsDamagedCopy: Bool = true) {
        (self.url, self.initial, self.keepsDamagedCopy, value) = (url, initial, keepsDamagedCopy, initial)
        load()
    }

    mutating func change(_ change: @escaping (inout Value) -> Void) {
        change(&value)
        pending.append(change)
        save()
    }

    mutating func retry() {
        if !pending.isEmpty { save() } else if !isLoaded { load() }
    }

    private mutating func load() {
        switch RequestFiles.read(Value.self, from: url) {
        case .value(let stored): value = stored
        case .missing: break
        case .damaged: if !keepsDamagedCopy { try? FileManager.default.removeItem(at: url) }
        case .unreadable(let error): return Self.log("read", error, url)
        }
        isLoaded = true
    }

    private mutating func save() {
        do {
            value = try RequestFiles.update(url, initial: initial) { stored in for change in pending { change(&stored) } }
            pending = []
            isLoaded = true
            if !keepsDamagedCopy { try? FileManager.default.removeItem(at: RequestFiles.damagedCopy(of: url)) }
        } catch {
            Self.log("write", error, url)
        }
    }

    private static func log(_ action: String, _ error: Error, _ url: URL) {
        Logger(subsystem: "com.mDNSShark", category: "RequestStore")
            .error("Could not \(action, privacy: .public) \(url.lastPathComponent, privacy: .public): \((error as NSError).code, privacy: .public)")
    }
}

/// What the request tester keeps between screens and launches.
@MainActor
final class RequestStore: ObservableObject {
    static let draftCap = 10, freeSavedCap = 10, historyCap = 50
    static let historyAge: TimeInterval = 7 * 86_400
    /// The whole history is one file, rewritten after every send.
    static let historyBodyCap = 64 << 10
    /// For all bodies together. Request bodies are never cut, because an entry can be sent again.
    static let historyTotalCap = 4 << 20

    let trust: TrustStore
    /// Hosts the user already agreed to change data on, for this launch only.
    var confirmation = SendConfirmation()

    @Published private var draftFile: RequestFile<[RequestDraft]>
    @Published private var savedFile: RequestFile<[RequestDraft]>
    @Published private var historyFile: RequestFile<[HistoryEntry]>
    private let now: () -> Date

    /// Requests that were neither sent nor saved as they are, newest first.
    var drafts: [RequestDraft] { draftFile.value }
    /// In the order they were first saved.
    var saved: [RequestDraft] { savedFile.value }
    /// Newest first.
    var history: [HistoryEntry] { historyFile.value }

    init(directory: URL = RequestFiles.directory, now: @escaping () -> Date = Date.init) {
        self.now = now
        trust = TrustStore(fileURL: directory.appendingPathComponent("trust.json"))
        draftFile = RequestFile(directory.appendingPathComponent("drafts.json"), initial: [])
        savedFile = RequestFile(directory.appendingPathComponent("saved.json"), initial: [])
        historyFile = RequestFile(directory.appendingPathComponent("history.json"), initial: [], keepsDamagedCopy: false)
        pruneHistory()
    }

    /// Call when the scene becomes active.
    func retryPendingWrites() {
        trust.retryPendingWrite()
        draftFile.retry()
        savedFile.retry()
        historyFile.retry()
        pruneHistory()
    }

    // MARK: Drafts

    func keep(draft: RequestDraft) {
        var draft = draft
        if let old = drafts.first(where: { $0.id == draft.id }) {
            draft.updatedAt = old.updatedAt
            if draft == old { return }
        }
        draft.updatedAt = now()
        draftFile.change { [draft] drafts in
            drafts.removeAll { $0.id == draft.id }
            drafts.insert(draft, at: 0)
            drafts = Array(drafts.prefix(Self.draftCap))
        }
    }

    func remove(draft id: UUID) {
        guard drafts.contains(where: { $0.id == id }) else { return }
        draftFile.change { $0.removeAll { $0.id == id } }
    }

    /// Whether the request is already saved or in the history as it is.
    func holds(_ request: RequestDraft) -> Bool {
        saved.contains { $0.hasSameContent(as: request) } || history.contains { $0.request.hasSameContent(as: request) }
    }

    // MARK: Saved requests

    func canSaveMore(hasProTools: Bool) -> Bool { hasProTools || saved.count < Self.freeSavedCap }

    /// Replaces the saved request with the same id, or adds one.
    func save(_ request: RequestDraft) {
        var request = request
        request.updatedAt = now()
        savedFile.change { [request] saved in
            if let index = saved.firstIndex(where: { $0.id == request.id }) { saved[index] = request } else { saved.append(request) }
        }
    }

    func remove(saved id: UUID) { savedFile.change { $0.removeAll { $0.id == id } } }

    // MARK: History

    func record(_ entry: HistoryEntry) {
        var entry = entry
        if let body = entry.response?.body, body.count > Self.historyBodyCap {
            entry.response?.body = Data(body.prefix(Self.historyBodyCap))
            entry.response?.bodyTruncated = true
        }
        let oldest = now().addingTimeInterval(-Self.historyAge)
        historyFile.change { [entry] history in
            history.insert(entry, at: 0)
            history = Self.fitting(history.filter { $0.sentAt > oldest }.prefix(Self.historyCap))
        }
    }

    func remove(entry id: UUID) { historyFile.change { $0.removeAll { $0.id == id } } }

    func clearHistory() { historyFile.change { $0 = [] } }

    /// The newest entries whose bodies stay under the total; the newest one always stays.
    private nonisolated static func fitting(_ entries: ArraySlice<HistoryEntry>) -> [HistoryEntry] {
        var total = 0
        let kept = entries.prefix {
            total += ($0.request.body?.utf8.count ?? 0) + ($0.response?.body?.count ?? 0)
            return total <= historyTotalCap
        }
        return Array(kept.isEmpty ? entries.prefix(1) : kept)
    }

    private func pruneHistory() {
        let oldest = now().addingTimeInterval(-Self.historyAge)
        if history.contains(where: { $0.sentAt <= oldest }) { historyFile.change { $0.removeAll { $0.sentAt <= oldest } } }
    }
}
