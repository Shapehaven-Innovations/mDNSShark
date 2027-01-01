import Foundation

/// Blocks all HTTP redirects on a `URLSession` request. Shared by every
/// LAN-only fetcher (`SSDPDescriptionFetcher`, `JNAPHNAPProbe`,
/// `GoogleWifiStatusProbe`) so a validated LAN-local starting URL can never
/// be redirected off-LAN by the responding device. Also collects the body: `URLSession.bytes` can lose what arrived before a
/// connection broke. Used for one task, whose callbacks come one at a time on the session's queue.
final class LANRedirectBlockingDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let probe: Int?
    private(set) var data = Data()
    private(set) var isCut = false
    /// Called once, after the last callback above; set before the task starts.
    var finished: ((Error?) -> Void)?

    /// `probe` is the request's id in `ScanTrafficLedger`.
    init(probe: Int? = nil) { self.probe = probe }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        ScanTrafficLedger.shared.setLocalPort(metrics.transactionMetrics.last?.localPort, of: probe)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
        let room = LANFetch.maxBytes - data.count
        data.append(chunk.prefix(room))
        guard chunk.count > room, !isCut else { return }
        isCut = true
        dataTask.cancel()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) { finished?(error) }
}

/// What a device answered to one request, also when the answer was a refusal or broke off.
struct LANReply {
    let url: URL
    let data: Data
    let status: Int?
    let headers: [(name: String, value: String)]
    /// Why `data` is not the whole body, nil when it is.
    let incomplete: String?

    var isOK: Bool { status.map((200...299).contains) ?? false }
}

extension URL {
    /// The same URL with an IP address written the system's way, so the address asked is the one that was checked.
    var withCanonicalHost: URL {
        guard let host, let address = LocalInterfaces.canonicalAddress(host), address != host, var parts = URLComponents(url: self, resolvingAgainstBaseURL: true) else { return self }
        parts.percentEncodedHost = address.contains(":") ? "[\(address.replacingOccurrences(of: "%", with: "%25"))]" : address
        return parts.url ?? self
    }

    var servicePort: Int { port ?? (scheme?.lowercased() == "https" ? 443 : 80) }

    /// The path and query as sent, cut when a device made them longer than a title can be.
    var shortPath: String {
        let full = path(percentEncoded: true) + (query(percentEncoded: true).map { "?\($0)" } ?? "")
        return full.isEmpty ? "/" : full.count > 100 ? full.prefix(100) + "…" : full
    }
}

/// One HTTP request of the scanner to a device on the local network.
enum LANFetch {
    /// Device descriptions are a few KB; of a longer reply only the start is kept, so it cannot fill the memory.
    static let maxBytes = 262_144

    /// Uses its own session, so the connection closes after the reply instead of idling for a minute.
    static func data(for request: URLRequest) async throws -> LANReply {
        try Task.checkCancellation()
        let probe = request.url.flatMap { ScanTrafficLedger.shared.record($0) }
        let configuration = URLSessionConfiguration.ephemeral
        // The request timeout only counts silence, so this ends a reply that never stops.
        configuration.timeoutIntervalForResource = 15
        let body = LANRedirectBlockingDelegate(probe: probe)
        let session = URLSession(configuration: configuration, delegate: body, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let task = session.dataTask(with: request)
        let error = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                body.finished = { continuation.resume(returning: $0) }
                task.resume()
            }
        } onCancel: { task.cancel() }
        try Task.checkCancellation()
        guard let response = task.response else { throw error ?? URLError(.badServerResponse) }
        let incomplete = body.isCut ? "Cut at 256 KB" : error.map { ($0 as? URLError)?.code == .timedOut ? "Ended at the timeout" : "Closed early" }
        let http = response as? HTTPURLResponse
        let headers = (http?.allHeaderFields ?? [:]).map { (name: "\($0.key)", value: "\($0.value)") }.sorted { $0.name < $1.name }
        return LANReply(url: request.url ?? URL(fileURLWithPath: "/"), data: body.data, status: http?.statusCode, headers: headers, incomplete: incomplete)
    }
}
