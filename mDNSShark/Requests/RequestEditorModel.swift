// mDNSShark/Requests/RequestEditorModel.swift
import Foundation
import HTTPExchange

/// The capture tunnel, as the request tester needs it: a request sent while it runs would go through it.
@MainActor
protocol CaptureControl: AnyObject {
    func isTunnelActive() async -> Bool
    /// False when the tunnel could not be stopped.
    func stopAnyTunnel() async -> Bool
}

extension PacketCaptureManager: CaptureControl {}

/// The request being written, its sending and the result.
@MainActor
final class RequestEditorModel: ObservableObject {
    typealias Send = @MainActor (URLRequest, @escaping @Sendable (String, Int) -> String?) async -> RequestSender.Outcome

    enum Phase { case idle, stoppingCapture, sending }

    /// Why the request was not sent, and the header row to blame if there is one.
    struct Problem: Equatable {
        var text: String
        var headerID: UUID?
    }

    struct Confirmation: Equatable {
        let method: String
        let host: String
        var text: String { "\(method) to \(host) can change data on that device. Send?" }
    }

    struct Result {
        /// As sent, because the user can edit the draft while the reply is on screen.
        let request: RequestDraft
        let outcome: RequestSender.Outcome
        let captureStopped: Bool
        let body: ResponseBody?
    }

    @Published private(set) var draft: RequestDraft {
        didSet { if draft != oldValue { problem = nil } }
    }
    /// Kept apart from the URL, which has no place for blank and turned-off rows.
    @Published var queryRows: [QueryRow] {
        didSet { draft.url = QueryEditor.apply(queryRows, to: draft.url) }
    }
    @Published private(set) var phase = Phase.idle
    @Published private(set) var result: Result?
    @Published private(set) var problem: Problem?
    @Published var confirming: Confirmation?
    @Published private(set) var isCaptureRunning = false
    /// Header names that a followed redirect left behind.
    @Published private(set) var withheldHeaders: [String] = []

    private let store: RequestStore
    private let capture: CaptureControl
    private let blockedAddresses: () -> Set<String>
    private let sender: Send
    private(set) var task: Task<Void, Never>?

    static let blank = RequestDraft(method: "GET", url: "https://")

    init(store: RequestStore, capture: CaptureControl, blockedAddresses: @escaping () -> Set<String>,
         sender: @escaping Send = { await RequestSender(trust: $1).send($0) }) {
        let draft = store.draft ?? Self.blank
        self.draft = draft
        queryRows = QueryEditor.items(from: draft.url)
        self.store = store
        self.capture = capture
        self.blockedAddresses = blockedAddresses
        self.sender = sender
    }

    // MARK: Editing

    var url: String {
        get { draft.url }
        set {
            guard newValue != draft.url else { return }
            draft.url = newValue
            // Turned-off rows are not in the URL, so they are carried over.
            queryRows = QueryEditor.items(from: newValue) + queryRows.filter { !$0.enabled }
        }
    }

    var method: String {
        get { draft.method }
        set { draft.method = newValue.trimmingCharacters(in: .whitespacesAndNewlines) }
    }

    var headers: [HeaderField] {
        get { draft.headers }
        set { draft.headers = newValue }
    }

    var body: String {
        get { draft.body ?? "" }
        set { draft.body = newValue.isEmpty ? nil : newValue }
    }

    var contentType: String? {
        get { contentTypeIndex.map { draft.headers[$0].value } }
        set {
            switch (contentTypeIndex, newValue) {
            case (let index?, let value?): draft.headers[index].value = value
            case (let index?, nil): draft.headers.remove(at: index)
            case (nil, let value?): draft.headers.append(HeaderField(name: "Content-Type", value: value))
            case (nil, nil): break
            }
        }
    }

    private var contentTypeIndex: Int? { draft.headers.firstIndex { $0.enabled && $0.name.lowercased() == "content-type" } }

    var isBlank: Bool {
        draft.method == Self.blank.method && draft.url == Self.blank.url && draft.headers.isEmpty && draft.body == nil
    }

    func clear() {
        cancel()
        replaceDraft(RequestDraft(method: Self.blank.method, url: Self.blank.url))
        result = nil
    }

    private func replaceDraft(_ new: RequestDraft) {
        draft = new
        withheldHeaders = []
        queryRows = QueryEditor.items(from: new.url)
    }

    /// Keeps the request for the next time the screen opens.
    func keepDraft() {
        if isBlank { return store.setDraft(nil) }
        var kept = draft
        if let stored = store.draft {
            kept.updatedAt = stored.updatedAt
            if kept == stored { return }
        }
        kept.updatedAt = Date()
        store.setDraft(kept)
    }

    // MARK: Sending

    func refreshCapture() async { isCaptureRunning = await capture.isTunnelActive() }

    func send() {
        guard phase == .idle else { return }
        problem = nil
        // An added row that was never filled in is not a mistake.
        var sent = draft
        sent.headers.removeAll { $0.name.isEmpty && $0.value.isEmpty }
        do {
            let request = try QueryEditor.buildRequest(sent, blockedAddresses: blockedAddresses())
            guard let method = request.httpMethod, let host = request.url.flatMap(RequestTargetPolicy.target(url:))?.host else { return }
            if store.confirmation.needsConfirmation(method: method, host: host) {
                confirming = Confirmation(method: method, host: host)
                return
            }
            phase = .sending
            task = Task { await run(request, draft: sent) }
        } catch let error as QueryEditor.BuildError {
            problem = Self.problem(for: error)
        } catch {
            problem = Problem(text: error.localizedDescription)
        }
    }

    func confirmSend() {
        guard let confirming else { return }
        store.confirmation.confirmed(host: confirming.host)
        self.confirming = nil
        send()
    }

    func cancel() { task?.cancel() }

    private func run(_ request: URLRequest, draft: RequestDraft) async {
        defer { phase = .idle }
        let wasAnnounced = isCaptureRunning
        await refreshCapture()
        let mustStop = isCaptureRunning
        if mustStop {
            // The capture started after the note about it could be shown, so the user has not agreed to stop it.
            guard wasAnnounced else {
                problem = Problem(text: "A capture is running. Tap Send again to stop it and send the request.")
                return
            }
            phase = .stoppingCapture
            let stopped = await capture.stopAnyTunnel()
            await refreshCapture()
            if Task.isCancelled { return }
            guard stopped else {
                problem = Problem(text: "The capture tunnel is still running, so the request was not sent. Stop it in the Packets tab and try again.")
                return
            }
            phase = .sending
        }
        if Task.isCancelled { return }
        result = nil
        let outcome = await sender(request, store.trust.snapshot())
        // The user stopped it, so there is nothing to explain; a reply that already began is still shown.
        if outcome.error == .cancelled, outcome.response == nil { return }
        let response = outcome.response
        let body = await Task.detached(priority: .userInitiated) { response.map { ResponseBody($0) } }.value
        result = Result(request: draft, outcome: outcome, captureStopped: mustStop, body: body)
    }

    private static func problem(for error: QueryEditor.BuildError) -> Problem {
        guard case .invalidHeader(let id, let reason) = error else { return Problem(text: error.message) }
        let text = switch reason {
        case .emptyName: "This header has no name."
        case .nameNotToken: "A header name can hold only letters, digits and signs such as - and _, without spaces."
        case .nameTooLong: "This header name is too long."
        case .valueHasLineBreak: "A header value cannot contain a line break."
        case .valueNotVisibleASCII: "A header value can hold only plain letters, digits and signs, without accents or curly quotes."
        case .valueTooLong: "This header value is too long."
        case .valueHasOuterWhitespace: "Remove the space before or after this header value."
        }
        return Problem(text: text, headerID: id)
    }

    // MARK: Certificate and redirect

    struct UntrustedCertificate: Equatable {
        let host: String
        let port: Int
        let sha256: String?
        let summary: String?
        let canApprove: Bool
        /// The fingerprint approved earlier, when the server now shows another one.
        let approvedBefore: String?
    }

    var untrustedCertificate: UntrustedCertificate? {
        guard case .untrustedCertificate(let host, let port, let sha256, let summary, let canApprove) = result?.outcome.error else { return nil }
        let approved = store.trust.approval(host: host, port: port)
        return UntrustedCertificate(host: host, port: port, sha256: sha256, summary: summary, canApprove: canApprove,
                                    approvedBefore: approved == sha256 ? nil : approved)
    }

    /// Whether the reply came over a certificate the user approved by hand.
    var isTrustedByUser: Bool {
        guard let result, let hash = result.outcome.response?.serverCertificateSHA256,
              let target = RequestTargetPolicy.target(urlString: result.request.url) else { return false }
        return store.trust.approval(host: target.host, port: target.port) == hash
    }

    /// Approves exactly the certificate on screen and sends the same request again.
    func approveAndResend() {
        guard phase == .idle, let result, let certificate = untrustedCertificate, certificate.canApprove, let hash = certificate.sha256,
              store.trust.approve(host: certificate.host, port: certificate.port, sha256: hash) else { return }
        if draft != result.request { replaceDraft(result.request) }
        send()
    }

    var redirect: (draft: RequestDraft, dropped: [String])? {
        guard let result, let response = result.outcome.response,
              let location = response.headers.first(where: { $0.name.lowercased() == "location" })?.value else { return nil }
        return RedirectPolicy.next(from: result.request, status: response.status, location: location)
    }

    func followRedirect() {
        guard phase == .idle, let redirect else { return }
        replaceDraft(redirect.draft)
        withheldHeaders = redirect.dropped
        send()
    }
}

extension NetworkScanViewModel {
    /// Addresses and names of the payment terminals in the last scan. The request tester never sends to these.
    var paymentTerminalHosts: Set<String> {
        Set(devices.filter { $0.deviceType == .paymentTerminal }.flatMap { [$0.ipAddress, $0.hostname] + $0.addresses })
    }
}
