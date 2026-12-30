import Foundation

/// Blocks all HTTP redirects on a `URLSession` request. Shared by every
/// LAN-only fetcher (`SSDPDescriptionFetcher`, `JNAPHNAPProbe`,
/// `GoogleWifiStatusProbe`) so a validated LAN-local starting URL can never
/// be redirected off-LAN by the responding device.
final class LANRedirectBlockingDelegate: NSObject, URLSessionTaskDelegate {
    private let probe: Int?

    /// `probe` is the request's id in `ScanTrafficLedger`.
    init(probe: Int? = nil) { self.probe = probe }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        ScanTrafficLedger.shared.setLocalPort(metrics.transactionMetrics.last?.localPort, of: probe)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

/// One HTTP request of the scanner to a device on the local network.
enum LANFetch {
    /// Uses its own session, so the connection closes after the reply instead of idling for a minute.
    static func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        try Task.checkCancellation()
        let probe = request.url.flatMap { ScanTrafficLedger.shared.record($0) }
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }
        return try await session.data(for: request, delegate: LANRedirectBlockingDelegate(probe: probe))
    }
}
