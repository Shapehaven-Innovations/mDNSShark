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
        /// New for each attempt, so the same problem is shown and announced again.
        let id = UUID()
        var text: String
        var headerID: UUID?
    }

    /// The buttons that send, by their labels.
    enum Action: String {
        case send = "Send", followRedirect = "Follow redirect", trust = "Trust this certificate and send"
    }

    struct Confirmation: Equatable {
        let method: String
        let host: String
        fileprivate let draft: RequestDraft
        fileprivate let withheld: [String]
        fileprivate let action: Action
        var text: String { "\(method) to \(host) can change data on that device. Send?" }
    }

    struct Result: Identifiable {
        let id = UUID()
        /// As sent. The draft can differ: the user edits it, and a followed redirect goes elsewhere.
        let request: RequestDraft
        /// Header names a followed redirect left behind.
        let withheld: [String]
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

    private let store: RequestStore
    private let capture: CaptureControl
    private let blockedAddresses: () -> Set<String>
    private let sender: Send
    private(set) var task: Task<Void, Never>?
    /// Changes when the request is cleared, so a reply that still arrives is dropped.
    private var generation = 0

    static let blank = RequestDraft(method: "GET", url: "https://")

    init(store: RequestStore, capture: CaptureControl, blockedAddresses: @escaping () -> Set<String>,
         sender: @escaping Send = { await RequestSender(trust: $1).send($0) }) {
        let draft = store.draft ?? Self.blank
        self.draft = draft
        queryRows = QueryEditor.items(from: draft.url)
            + (draft.turnedOffQuery ?? []).map { QueryRow(typed: Substring($0), enabled: false) }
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
            && queryRows.allSatisfy { $0.name.isEmpty && $0.value.isEmpty }
    }

    func clear() {
        cancel()
        generation += 1
        draft = RequestDraft(method: Self.blank.method, url: Self.blank.url)
        queryRows = []
        result = nil
    }

    /// Keeps the request for the next time the screen opens.
    func keepDraft() {
        if isBlank { return store.setDraft(nil) }
        var kept = draft
        let turnedOff = queryRows.filter { !$0.enabled }.compactMap(\.typedText)
        kept.turnedOffQuery = turnedOff.isEmpty ? nil : turnedOff
        if let stored = store.draft {
            kept.updatedAt = stored.updatedAt
            if kept == stored { return }
        }
        kept.updatedAt = Date()
        store.setDraft(kept)
    }

    // MARK: Sending

    func refreshCapture() async { isCaptureRunning = await capture.isTunnelActive() }

    func send() { send(draft) }

    /// Also sends a followed redirect and a request repeated after an approval; neither changes what the user wrote.
    private func send(_ draft: RequestDraft, withheld: [String] = [], action: Action = .send) {
        guard phase == .idle else { return }
        problem = nil
        // An added row that was never filled in is not a mistake.
        var sent = draft
        sent.headers.removeAll { $0.name.isEmpty && $0.value.isEmpty }
        do {
            let request = try QueryEditor.buildRequest(sent, blockedAddresses: blockedAddresses())
            guard let method = request.httpMethod, let host = request.url.flatMap(RequestTargetPolicy.target(url:))?.host else { return }
            if store.confirmation.needsConfirmation(method: method, host: host) {
                confirming = Confirmation(method: method, host: host, draft: sent, withheld: withheld, action: action)
                return
            }
            phase = .sending
            task = Task { await run(request, draft: sent, withheld: withheld, action: action) }
        } catch let error as QueryEditor.BuildError {
            problem = action == .followRedirect ? Problem(text: "Redirect not followed. " + error.message) : Self.problem(for: error)
        } catch {
            problem = Problem(text: error.localizedDescription)
        }
    }

    /// Takes the confirmation shown, because the alert may already have cleared `confirming`.
    func confirmSend(_ confirmation: Confirmation) {
        store.confirmation.confirmed(host: confirmation.host)
        confirming = nil
        send(confirmation.draft, withheld: confirmation.withheld, action: confirmation.action)
    }

    func cancel() { task?.cancel() }

    private func run(_ request: URLRequest, draft: RequestDraft, withheld: [String], action: Action) async {
        defer { phase = .idle }
        let started = generation
        let wasAnnounced = isCaptureRunning
        await refreshCapture()
        let mustStop = isCaptureRunning
        if mustStop {
            // The capture started after the note about it could be shown, so the user has not agreed to stop it.
            guard wasAnnounced else {
                problem = Problem(text: "A capture is running. Tap \"\(action.rawValue)\" again to stop it first.")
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
        guard started == generation else { return }
        result = Result(request: draft, withheld: withheld, outcome: outcome, captureStopped: mustStop, body: body)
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
        send(result.request, withheld: result.withheld, action: .trust)
    }

    var redirect: (draft: RequestDraft, dropped: [String])? {
        guard let result, let response = result.outcome.response,
              let location = response.headers.first(where: { $0.name.lowercased() == "location" })?.value else { return nil }
        return RedirectPolicy.next(from: result.request, status: response.status, location: location)
    }

    func followRedirect() {
        guard phase == .idle, let redirect else { return }
        // Headers an earlier redirect withheld are still missing after this one.
        send(redirect.draft, withheld: (result?.withheld ?? []) + redirect.dropped, action: .followRedirect)
    }
}

extension NetworkScanViewModel {
    /// Addresses and names of the payment terminals in the last scan. The request tester never sends to these.
    var paymentTerminalHosts: Set<String> {
        Set(devices.filter { $0.deviceType == .paymentTerminal }.flatMap { [$0.ipAddress, $0.hostname] + $0.addresses })
    }
}
