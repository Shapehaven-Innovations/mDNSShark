import DeviceFingerprint
import Foundation
import Testing
@testable import mDNSShark

@MainActor
@Suite("Request editor")
struct RequestEditorModelTests {
    final class FakeCapture: CaptureControl {
        var isActive = false
        var canStop = true
        private(set) var stops = 0

        func isTunnelActive() async -> Bool { isActive }
        func stopAnyTunnel() async -> Bool {
            stops += 1
            if canStop { isActive = false }
            return canStop
        }
    }

    /// Answers every send with the next outcome and keeps the requests.
    final class FakeSender {
        var requests: [URLRequest] = []
        var trusted: [String?] = []
        var outcomes: [RequestSender.Outcome] = []
        var onSend: () -> Void = {}

        func send(_ request: URLRequest, _ trust: (String, Int) -> String?) -> RequestSender.Outcome {
            requests.append(request)
            trusted.append(trust("192.168.1.20", 443))
            onSend()
            return outcomes.isEmpty ? RequestSender.Outcome(response: response(200)) : outcomes.removeFirst()
        }
    }

    let capture = FakeCapture()
    let sender = FakeSender()
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)

    nonisolated static func response(_ status: Int, headers: [HeaderField] = [], body: Data? = nil, length: Int? = nil, cut: Bool = false) -> ResponseRecord {
        ResponseRecord(status: status, headers: headers, body: body, bodyLength: length ?? body?.count ?? 0, bodyTruncated: cut,
                       asSentHeaders: [], timing: ResponseTiming(), finishedAt: Date())
    }

    private func model(_ draft: RequestDraft? = nil, blocked: Set<String> = []) -> RequestEditorModel {
        RequestEditorModel(store: RequestStore(directory: folder), opening: draft.map { .draft($0) } ?? .new, capture: capture, blockedAddresses: { blocked }, sender: { [sender] in sender.send($0, $1) })
    }

    private func send(_ model: RequestEditorModel) async {
        model.send()
        await model.task?.value
    }

    @Test func aRefusedTargetNeverReachesTheSender() async {
        let model = model(RequestDraft(method: "GET", url: "http://example.com/"), blocked: ["192.168.1.9"])
        await send(model)
        #expect(model.problem?.text.hasPrefix("Plain HTTP") == true)
        model.url = "https://192.168.1.9/"
        #expect(model.problem == nil)
        await send(model)
        #expect(model.problem?.text.contains("payment") == true)
        model.url = "https://"
        await send(model)
        #expect(model.problem != nil)
        #expect(sender.requests.isEmpty)
    }

    @Test func getWithABodyIsRefused() async {
        let model = model(RequestDraft(method: "GET", url: "https://h/", body: "x"))
        await send(model)
        #expect(model.problem?.text.contains("body with GET") == true)
        #expect(sender.requests.isEmpty)
    }

    @Test func aBadHeaderIsNamedAndABlankRowIsLeftOut() async {
        let blank = HeaderField(name: "", value: ""), bad = HeaderField(name: "X A", value: "1")
        let model = model(RequestDraft(method: "GET", url: "https://h/", headers: [blank, bad]))
        await send(model)
        #expect(model.problem?.headerID == bad.id)
        model.headers[1].name = "X-A"
        await send(model)
        #expect(sender.requests.first?.allHTTPHeaderFields == ["X-A": "1"])
        #expect(model.headers.count == 2)
    }

    @Test func theFirstPostToAHostAsks() async throws {
        let model = model(RequestDraft(method: "POST", url: "https://h/"))
        await send(model)
        #expect(model.confirming?.method == "POST")
        #expect(model.confirming?.host == "h")
        #expect(sender.requests.isEmpty)
        let shown = try #require(model.confirming)
        // The alert can clear this before its button runs.
        model.confirming = nil
        model.confirmSend(shown)
        await model.task?.value
        await send(model)
        #expect(model.confirming == nil)
        #expect(sender.requests.count == 2)
        model.url = "https://other/"
        await send(model)
        #expect(model.confirming?.host == "other")
    }

    @Test func anAnnouncedCaptureIsStoppedFirst() async {
        capture.isActive = true
        let model = model(RequestDraft(method: "GET", url: "https://h/"))
        await model.refreshCapture()
        sender.onSend = { [capture] in #expect(!capture.isActive) }
        await send(model)
        #expect(capture.stops == 1)
        #expect(sender.requests.count == 1)
        #expect(model.result?.captureStopped == true)
        #expect(!model.isCaptureRunning)
    }

    @Test func aCaptureTheUserWasNotToldAboutIsNotStopped() async {
        capture.isActive = true
        let model = model(RequestDraft(method: "GET", url: "https://h/"))
        await send(model)
        #expect(capture.stops == 0)
        #expect(sender.requests.isEmpty)
        #expect(model.problem != nil)
        await send(model)
        #expect(capture.stops == 1)
        #expect(sender.requests.count == 1)
    }

    @Test func aCaptureThatKeepsRunningBlocksTheSend() async {
        (capture.isActive, capture.canStop) = (true, false)
        let model = model(RequestDraft(method: "GET", url: "https://h/"))
        await model.refreshCapture()
        await send(model)
        #expect(sender.requests.isEmpty)
        #expect(model.problem?.text.contains("still running") == true)
        #expect(model.phase == .idle)
    }

    private func untrusted(_ hash: String, canApprove: Bool = true) -> RequestSender.Outcome {
        RequestSender.Outcome(error: .untrustedCertificate(host: "192.168.1.20", port: 443, sha256: hash, summary: nil, canApprove: canApprove))
    }

    @Test func approvingACertificateSendsTheSameRequestAgain() async {
        let first = String(repeating: "a", count: 64), second = String(repeating: "b", count: 64)
        let model = model(RequestDraft(method: "GET", url: "https://192.168.1.20/a"))
        sender.outcomes = [untrusted(first), untrusted(second)]
        await send(model)
        #expect(model.untrustedCertificate?.approvedBefore == nil)
        model.url = "https://192.168.1.20/b"
        model.approveAndResend()
        await model.task?.value
        #expect(sender.requests.map { $0.url?.path } == ["/a", "/a"])
        #expect(sender.trusted == [nil, first])
        // What the user typed in the meantime stays.
        #expect(model.url == "https://192.168.1.20/b")
        // The device then shows another certificate.
        #expect(model.untrustedCertificate?.approvedBefore == first)
    }

    @Test func aPublicCertificateCannotBeApproved() async {
        let model = model(RequestDraft(method: "GET", url: "https://192.168.1.20/"))
        sender.outcomes = [untrusted(String(repeating: "a", count: 64), canApprove: false)]
        await send(model)
        model.approveAndResend()
        await model.task?.value
        #expect(sender.requests.count == 1)
    }

    @Test func followingARedirectNamesTheHeadersLeftBehind() async {
        let headers = [HeaderField(name: "Authorization", value: "x"), HeaderField(name: "Accept", value: "*/*")]
        let model = model(RequestDraft(method: "GET", url: "https://h/a?x=1", headers: headers))
        sender.outcomes = [RequestSender.Outcome(response: Self.response(302, headers: [HeaderField(name: "Location", value: "https://other/b?y=2")]))]
        await send(model)
        #expect(sender.requests.count == 1)
        model.followRedirect()
        await model.task?.value
        #expect(sender.requests.last?.url?.absoluteString == "https://other/b?y=2")
        #expect(sender.requests.last?.allHTTPHeaderFields == ["Accept": "*/*"])
        #expect(model.result?.withheld == ["Authorization"])
        #expect(model.redirect == nil)
        #expect(model.url == "https://h/a?x=1")
        #expect(model.headers == headers)
    }

    @Test func aRefusedRedirectKeepsTheRequestAndTheReply() async {
        let model = model(RequestDraft(method: "GET", url: "https://h/"))
        sender.outcomes = [RequestSender.Outcome(response: Self.response(302, headers: [HeaderField(name: "Location", value: "http://example.com/")]))]
        await send(model)
        model.followRedirect()
        await model.task?.value
        #expect(model.problem?.text.hasPrefix("Redirect not followed. Plain HTTP") == true)
        #expect(sender.requests.count == 1)
        #expect(model.url == "https://h/")
        #expect(model.redirect != nil)
    }

    /// "Send" would repeat the first request, so the text names the button that was used.
    @Test func anUnannouncedCaptureNamesTheRedirectButton() async {
        let model = model(RequestDraft(method: "GET", url: "https://h/"))
        sender.outcomes = [RequestSender.Outcome(response: Self.response(302, headers: [HeaderField(name: "Location", value: "/done")]))]
        await send(model)
        capture.isActive = true
        model.followRedirect()
        await model.task?.value
        #expect(model.problem?.text.contains("\"Follow redirect\"") == true)
        model.followRedirect()
        await model.task?.value
        #expect(sender.requests.map { $0.url?.path } == ["/", "/done"])
    }

    @Test func aReplyThatArrivesAfterClearIsDropped() async {
        let model = model(RequestDraft(method: "GET", url: "https://h/"))
        sender.outcomes = [RequestSender.Outcome(response: Self.response(200), error: .cancelled)]
        sender.onSend = { model.clear() }
        await send(model)
        #expect(model.result == nil)
        #expect(model.isBlank)
        #expect(model.phase == .idle)
    }

    @Test func turnedOffParametersSurviveClosing() {
        let first = model(RequestDraft(method: "GET", url: "https://h/?token=a+b%2f/&b=2"))
        first.queryRows[0].enabled = false
        first.keepDraft()
        let second = model(stored.drafts.first)
        #expect(second.url == "https://h/?b=2")
        #expect(second.queryRows.map(\.name) == ["b", "token"])
        second.queryRows[1].enabled = true
        #expect(second.url == "https://h/?b=2&token=a+b%2f/")
    }

    @Test func stoppingShowsNothing() async {
        let model = model(RequestDraft(method: "GET", url: "https://h/"))
        sender.outcomes = [RequestSender.Outcome(error: .cancelled)]
        await send(model)
        #expect(model.result == nil)
        #expect(model.phase == .idle)
    }

    @Test func queryRowsAndURLFollowEachOther() {
        let model = model(RequestDraft(method: "GET", url: "https://h/?a=1&b=2"))
        let ids = model.queryRows.map(\.id)
        model.queryRows[0].enabled = false
        model.queryRows[1].value = "3"
        #expect(model.url == "https://h/?b=3")
        #expect(model.queryRows.map(\.id) == ids)
        model.url = "https://h/?c=4"
        #expect(model.queryRows.map(\.name) == ["c", "a"])
        model.queryRows[1].enabled = true
        #expect(model.url == "https://h/?c=4&a=1")
    }

    @Test func contentTypeEditsTheHeader() {
        let model = model(RequestDraft(method: "POST", url: "https://h/", headers: [HeaderField(name: "content-type", value: "a/b")]))
        model.contentType = "application/json"
        #expect(model.headers.map(\.value) == ["application/json"])
        model.contentType = nil
        #expect(model.headers.isEmpty)
        model.contentType = "text/plain"
        #expect(model.headers.map(\.name) == ["Content-Type"])
    }

    private var stored: RequestStore { RequestStore(directory: folder) }

    @Test func theDraftSurvivesClosingAndClearingRemovesIt() {
        let first = model()
        first.keepDraft()
        #expect(stored.drafts.isEmpty)
        first.url = "https://h/x"
        first.method = "put"
        first.keepDraft()
        #expect(stored.drafts.map(\.url) == ["https://h/x"])
        #expect(stored.drafts.map(\.method) == ["put"])
        first.clear()
        #expect(first.isBlank)
        first.keepDraft()
        #expect(stored.drafts.isEmpty)
    }

    @Test func aSentRequestLeavesNoDraftUntilItIsEdited() async {
        let model = model(RequestDraft(method: "GET", url: "https://h/?a=1&b=2"))
        model.queryRows[0].enabled = false
        model.headers = [HeaderField(name: "", value: "")]
        model.keepDraft()
        #expect(stored.drafts.count == 1)
        await send(model)
        model.keepDraft()
        #expect(stored.drafts.isEmpty)
        #expect(stored.history.map(\.request.url) == ["https://h/?b=2"])
        #expect(stored.history.first?.request.turnedOffQuery == ["a=1"])
        model.method = "HEAD"
        model.keepDraft()
        #expect(stored.drafts.map(\.method) == ["HEAD"])
    }

    @Test func everyOutcomeIsRecordedAndARefusalIsNot() async {
        let model = model(RequestDraft(method: "GET", url: "https://h/"))
        sender.outcomes = [RequestSender.Outcome(error: .cancelled), RequestSender.Outcome(error: .transport(code: -1001, text: "Timed out"))]
        await send(model)
        await send(model)
        model.url = "http://example.com/"
        await send(model)
        #expect(stored.history.map(\.error) == ["Timed out", "Stopped before the reply was complete"])
    }

    @Test func aHistoryEntryOpensWithItsReply() {
        let store = stored
        let request = RequestDraft(method: "GET", url: "https://h/")
        store.record(HistoryEntry(id: UUID(), sentAt: Date(), request: request, withheld: ["Cookie"],
                                  response: Self.response(200, body: Data("hi".utf8)), error: nil, captureStopped: false))
        let model = RequestEditorModel(store: store, opening: .history(store.history[0]), capture: capture, blockedAddresses: { [] })
        #expect(model.url == "https://h/")
        #expect(model.result?.body?.text == "hi")
        #expect(model.result?.withheld == ["Cookie"])
        #expect(model.result?.sentAt != nil)
        model.keepDraft()
        #expect(store.drafts.isEmpty)
    }

    @Test func aCommandInTheAddressFillsTheRequest() {
        let model = model(RequestDraft(method: "GET", url: "https://h/?old=1", headers: [HeaderField(name: "Old", value: "1")]))
        model.queryRows[0].enabled = false
        model.url = "curl 'https://h/new?a=1' \\\n  -k -H 'A: 1' -d x"
        #expect(model.isCurlCommand)
        model.fillFromCurl()
        #expect(model.url == "https://h/new?a=1")
        #expect(model.method == "POST")
        #expect(model.body == "x")
        #expect(model.headers.map(\.name) == ["A", "Content-Type"])
        #expect(model.queryRows.map(\.name) == ["a"])
        #expect(model.note?.contains("-k") == true)
        model.url = "curl 'https://h/"
        model.fillFromCurl()
        #expect(model.problem != nil)
        #expect(model.url == "curl 'https://h/")
    }

    @Test func aPastedCommandIsKeptAsADraft() {
        let store = stored
        let draft = RequestDraft(method: "GET", url: "https://h/", origin: .curl)
        RequestEditorModel(store: store, opening: .prepared(draft, note: "n"), capture: capture, blockedAddresses: { [] }).keepDraft()
        #expect(store.drafts.map(\.id) == [draft.id])
        let reopened = RequestEditorModel(store: store, opening: .draft(store.drafts[0]), capture: capture, blockedAddresses: { [] })
        #expect(reopened.note == "n")
    }

    @Test func aPreparedRequestBecomesADraftOnlyWhenChanged() {
        let store = stored
        let filled = RequestDraft(method: "GET", url: "http://192.168.1.1/?a=1", origin: .device(ip: "192.168.1.1", port: 80))
        let model = RequestEditorModel(store: store, opening: .prepared(filled, note: "n"), capture: capture, blockedAddresses: { [] })
        #expect(model.note == "n")
        model.keepDraft()
        #expect(store.drafts.isEmpty)
        model.queryRows[0].enabled = false
        model.keepDraft()
        #expect(store.drafts.map(\.id) == [filled.id])
    }

    @Test func savingAndChangingASavedRequest() throws {
        let store = stored
        let first = RequestEditorModel(store: store, capture: capture, blockedAddresses: { [] })
        first.url = "https://h/a?token=x"
        #expect(first.suggestedName == "GET h/a")
        #expect(first.saveNew(name: " Status ", hasProTools: false))
        #expect(!first.hasUnsavedChanges)
        first.keepDraft()
        #expect(store.drafts.isEmpty)
        let saved = try #require(store.saved.first)
        #expect(saved.name == "Status")

        let second = RequestEditorModel(store: store, opening: .saved(saved), capture: capture, blockedAddresses: { [] })
        second.url = "https://h/b"
        second.keepDraft()
        #expect(store.saved.first?.url == "https://h/a?token=x")
        #expect(store.drafts.first?.name == nil)
        // The link to the saved request survives in the draft.
        let third = RequestEditorModel(store: store, opening: .draft(store.drafts[0]), capture: capture, blockedAddresses: { [] })
        third.saveChanges()
        #expect(store.saved.map(\.url) == ["https://h/b"])
        #expect(store.saved.map(\.id) == [saved.id])
        #expect(store.saved.first?.name == "Status")
        store.remove(saved: saved.id)
        #expect(third.savedOriginal == nil)
    }

    @Test func theContentBeforeSaveChangesIsKeptAsADraft() {
        let store = stored
        store.save(RequestDraft(method: "GET", url: "https://h/old"))
        let model = RequestEditorModel(store: store, opening: .saved(store.saved[0]), capture: capture, blockedAddresses: { [] })
        model.url = "https://h/new"
        model.saveChanges()
        model.url = "https://h/old"
        model.keepDraft()
        #expect(store.drafts.map(\.url) == ["https://h/old"])
    }

    @Test func anUnfilledRequestIsNoDraft() {
        let model = model()
        model.headers = [HeaderField(name: "", value: "")]
        model.queryRows = [QueryRow(name: "", value: "")]
        model.keepDraft()
        model.url = " "
        model.keepDraft()
        #expect(stored.drafts.isEmpty)
    }

    @Test func closingDuringASendLeavesOnlyLaterEditsAsADraft() async {
        let sent = model(RequestDraft(method: "GET", url: "https://h/"))
        sender.onSend = { sent.keepDraft() }
        await send(sent)
        #expect(stored.drafts.isEmpty)
        let edited = model(RequestDraft(method: "GET", url: "https://h/2"))
        sender.onSend = {
            edited.url = "https://h/3"
            edited.keepDraft()
        }
        await send(edited)
        #expect(stored.drafts.map(\.url) == ["https://h/3"])
    }

    @Test func theFreeLimitStopsTheEleventhSave() {
        let store = stored
        let model = RequestEditorModel(store: store, capture: capture, blockedAddresses: { [] })
        model.url = "https://h/"
        for _ in 0..<10 { #expect(model.saveNew(name: "", hasProTools: false)) }
        #expect(!model.saveNew(name: "", hasProTools: false))
        #expect(store.saved.count == 10)
        // Changing one of them is still free.
        model.url = "https://h/2"
        model.saveChanges()
        #expect(store.saved.last?.url == "https://h/2")
        #expect(model.saveNew(name: "", hasProTools: true))
    }

    @Test func paymentTerminalsAreBlockedByAddressAndName() {
        let scan = NetworkScanViewModel()
        let maker = PaymentTerminalHint.vendorNames.first
        scan.devices = [DiscoveredDevice(hostname: "till.local", ipAddress: "192.168.1.9", manufacturer: maker, openPorts: [], addresses: ["192.168.1.10"]),
                        DiscoveredDevice(hostname: "nas.local", ipAddress: "192.168.1.30")]
        #expect(scan.paymentTerminalHosts == ["till.local", "192.168.1.9", "192.168.1.10"])
    }

    // MARK: Response body

    @Test func jsonLayoutKeepsOrderAndDigits() {
        let json = #"{"b":1.0,"a":[12345678901234567890, {}],"s":"x{,}\"\\","e":[ ]}"#
        #expect(JSONLayout.indented(Data(json.utf8)) == """
        {
          "b": 1.0,
          "a": [
            12345678901234567890,
            {}
          ],
          "s": "x{,}\\"\\\\",
          "e": []
        }
        """)
        #expect(JSONLayout.indented(Data("{oops".utf8)) == nil)
        let deep = String(repeating: "[", count: 400) + Array(repeating: "1", count: 20_000).joined(separator: ",") + String(repeating: "]", count: 400)
        #expect(JSONLayout.indented(Data(deep.utf8)) == nil)
    }

    @Test func bodyNotesSayWhatIsMissing() {
        #expect(ResponseBody(Self.response(204)).notes == ["No body."])
        var unread = Self.response(401, cut: true)
        unread.bodyLength = nil
        #expect(ResponseBody(unread).notes == ["The body was not read. Its size is unknown."])
        let cut = ResponseBody(Self.response(200, body: Data("[1,2".utf8), length: 5_000_000, cut: true))
        #expect(cut.notes == ["First 4 bytes of 5 MB kept. The rest was discarded."])
        #expect(cut.formattedPieces == nil)
        #expect(ResponseBody(Self.response(200, body: Data([0, 1, 2]))).hex != nil)
        #expect(ResponseBody(Self.response(200, body: Data("[1]".utf8))).formattedPieces == ["[\n  1\n]"])
    }
}
