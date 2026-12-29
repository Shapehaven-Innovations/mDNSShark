import Foundation
import Testing
@testable import mDNSShark

@MainActor
@Suite("Request store")
struct RequestStoreTests {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func store(at date: Date? = nil) -> RequestStore { RequestStore(directory: folder, now: { [start] in date ?? start }) }

    private func entry(_ number: Int = 0, at date: Date? = nil, body: Data? = nil) -> HistoryEntry {
        HistoryEntry(id: UUID(), sentAt: date ?? start, request: RequestDraft(method: "GET", url: "https://h/\(number)"), withheld: [],
                     response: RequestEditorModelTests.response(200, body: body), error: nil, captureStopped: false)
    }

    @Test func everythingIsReadBack() {
        let first = store()
        first.save(RequestDraft(name: "A", method: "GET", url: "https://h/"))
        first.keep(draft: RequestDraft(method: "PUT", url: "https://d/"))
        first.record(entry())
        let second = store()
        #expect(second.saved == first.saved)
        #expect(second.drafts == first.drafts)
        #expect(second.history == first.history)
        #expect(second.saved.count == 1 && second.drafts.count == 1 && second.history.count == 1)
    }

    @Test func historyKeepsTheNewestFifty() {
        let store = store()
        for number in 0..<52 { store.record(entry(number)) }
        #expect(store.history.count == 50)
        #expect(store.history.first?.request.url == "https://h/51")
        #expect(store.history.last?.request.url == "https://h/2")
    }

    @Test func historyExpiresOnDiskAfterSevenDays() {
        store().record(entry(1, at: start))
        #expect(store(at: start.addingTimeInterval(6 * 86_400)).history.count == 1)
        #expect(store(at: start.addingTimeInterval(8 * 86_400)).history.isEmpty)
        // Read with the old clock again: the file itself was pruned.
        #expect(store().history.isEmpty)
    }

    @Test func aLongBodyIsCutAndItsLengthKept() {
        let store = store()
        store.record(entry(body: Data(repeating: 0x61, count: 100_000)))
        #expect(store.history.first?.response?.body?.count == RequestStore.historyBodyCap)
        #expect(store.history.first?.response?.bodyLength == 100_000)
        #expect(store.history.first?.response?.bodyTruncated == true)
    }

    @Test func clearingHistoryLeavesSavedRequests() {
        let first = store()
        first.record(entry())
        first.save(RequestDraft(method: "GET", url: "https://h/"))
        first.clearHistory()
        #expect(store().history.isEmpty)
        #expect(store().saved.count == 1)
    }

    /// It can hold passwords and would never expire; damaged saved requests are kept aside.
    @Test func aDamagedHistoryIsDeleted() throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let history = folder.appendingPathComponent("history.json"), saved = folder.appendingPathComponent("saved.json")
        for file in [history, saved] { try Data("not json".utf8).write(to: file) }
        let store = store()
        #expect(!FileManager.default.fileExists(atPath: history.path))
        store.record(entry())
        store.save(RequestDraft(method: "GET", url: "https://h/"))
        #expect(!FileManager.default.fileExists(atPath: RequestFiles.damagedCopy(of: history).path))
        #expect(FileManager.default.fileExists(atPath: RequestFiles.damagedCopy(of: saved).path))
    }

    @Test func largeRequestBodiesPushOutTheOldestEntries() {
        let store = store()
        func large(_ size: Int) -> HistoryEntry {
            let request = RequestDraft(method: "POST", url: "https://h/", body: String(repeating: "a", count: size))
            return HistoryEntry(id: UUID(), sentAt: start, request: request, withheld: [], response: nil, error: nil, captureStopped: false)
        }
        for _ in 0..<6 { store.record(large(1 << 20)) }
        #expect(store.history.count == 4)
        store.record(large(5 << 20))
        #expect(store.history.count == 1)
    }

    /// A folder in the file's place cannot be read or written, like a file while the phone is locked.
    @Test func aFailedWriteIsRepeatedOnTopOfTheFile() throws {
        store().record(entry(1))
        let file = folder.appendingPathComponent("history.json"), aside = folder.appendingPathComponent("aside")
        try FileManager.default.moveItem(at: file, to: aside)
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        let second = store()
        second.record(entry(2))
        #expect(second.history.map(\.request.url) == ["https://h/2"])
        try FileManager.default.removeItem(at: file)
        try FileManager.default.moveItem(at: aside, to: file)
        second.retryPendingWrites()
        #expect(second.history.map(\.request.url) == ["https://h/2", "https://h/1"])
        #expect(store().history == second.history)
    }

    @Test func draftsAreReplacedByIdAndLimited() {
        let store = store()
        var draft = RequestDraft(method: "GET", url: "https://h/a")
        store.keep(draft: draft)
        draft.url = "https://h/b"
        store.keep(draft: draft)
        #expect(store.drafts.map(\.url) == ["https://h/b"])
        for number in 0..<10 { store.keep(draft: RequestDraft(method: "GET", url: "https://h/\(number)")) }
        #expect(store.drafts.count == RequestStore.draftCap)
        #expect(!store.drafts.contains { $0.id == draft.id })
    }

    // MARK: Rows

    @Test func savedRowsShowTheNameOrTheAddress() {
        var request = RequestDraft(method: "POST", url: "https://h/a", headers: [HeaderField(name: "A", value: "1"), HeaderField(name: "", value: "")], body: "x")
        #expect(RequestRowModel(request: request).title == "h/a")
        #expect(RequestRowModel(request: request).detail == "Body, 1 header")
        request.name = "Login"
        #expect(RequestRowModel(request: request).title == "Login")
        #expect(RequestRowModel(request: request).detail == "h/a")
        #expect(RequestRowModel(request: RequestDraft(method: "GET", url: "http://h/")).title == "http://h/")
    }

    @Test func historyRowsShowTheResult() {
        var good = entry()
        good.response?.timing.total = 0.184
        #expect(RequestRowModel(entry: good, now: start).detail.hasPrefix("200 · 184 ms · "))
        let failed = HistoryEntry(id: UUID(), sentAt: start, request: good.request, withheld: [], response: nil, error: "Connection refused", captureStopped: false)
        #expect(RequestRowModel(entry: failed, now: start).detail.hasPrefix("Connection refused · "))
    }
}
