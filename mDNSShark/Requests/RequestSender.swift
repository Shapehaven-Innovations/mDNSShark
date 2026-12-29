// mDNSShark/Requests/RequestSender.swift
import DeviceFingerprint
import Foundation
import Security
import os

/// Sends one user-written request and reports what the server did: redirects are not followed and cookies are not kept.
final class RequestSender: Sendable {
    struct Outcome: Sendable {
        /// Can be set together with `error` when the connection failed during the body.
        var response: ResponseRecord?
        var error: SendError?
    }

    enum SendError: Error, Equatable, Sendable {
        case untrustedCertificate(host: String, port: Int, sha256: String?, summary: String?, canApprove: Bool)
        case transport(code: Int, text: String)
        case bodyTooLarge
        case cancelled
    }

    private let trust: @Sendable (String, Int) -> String?
    private let bodyCap: Int

    /// `trust` returns the approved leaf fingerprint for a host and port, see `TrustStore.snapshot()`.
    init(trust: @escaping @Sendable (String, Int) -> String?, bodyCap: Int = 1 << 20) {
        self.trust = trust
        self.bodyCap = bodyCap
    }

    func send(_ request: URLRequest) async -> Outcome {
        if Task.isCancelled { return Outcome(error: .cancelled) }
        guard let target = request.url.flatMap(RequestTargetPolicy.target(url:)) else {
            return Outcome(error: .transport(code: NSURLErrorBadURL, text: "This is not a complete URL."))
        }
        let exchange = RequestExchange(target: target, method: request.httpMethod ?? "GET", trust: trust, bodyCap: bodyCap)
        let session = URLSession(configuration: Self.configuration(), delegate: exchange, delegateQueue: nil)
        let task = session.dataTask(with: request)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                exchange.start(continuation)
                task.resume()
                // The session holds its delegate until it is invalidated, which happens once this task ends.
                session.finishTasksAndInvalidate()
            }
        } onCancel: {
            task.cancel()
        }
    }

    /// The total limit ends endless replies such as a camera's video stream, which never go idle.
    static let totalTimeout: TimeInterval = 300

    private static func configuration() -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.waitsForConnectivity = false
        configuration.timeoutIntervalForRequest = 30
        configuration.timeoutIntervalForResource = totalTimeout
        return configuration
    }

    /// Only an exact fingerprint match, and only on the local network.
    static func accepts(host: String, approved: String?, presented: String?) -> Bool {
        guard let approved, let presented else { return false }
        return RequestTargetPolicy.isLocal(host) && approved == presented
    }

    static func text(code: Int, method: String, host: String, responseStarted: Bool, fallback: String) -> String {
        switch code {
        case NSURLErrorTimedOut: return responseStarted ? "The response did not finish in time" : "Timed out after 30 seconds"
        case NSURLErrorCannotConnectToHost: return "Connection refused"
        case NSURLErrorNotConnectedToInternet:
            // iOS reports a denied Local Network permission with this same code.
            return RequestTargetPolicy.isLocal(host)
                ? "The phone is offline, or Local Network access is off for mDNSShark in Settings" : "The phone is offline"
        case NSURLErrorNetworkConnectionLost where ["GET", "HEAD"].contains(method):
            return "The server closed the connection before the reply was complete. iOS may have sent this request more than once"
        case NSURLErrorSecureConnectionFailed: return "TLS handshake failed"
        case NSURLErrorAppTransportSecurityRequiresSecureConnection: return "Blocked by App Transport Security"
        default: return fallback
        }
    }
}

/// The delegate of one send. URLSession calls it on one serial queue; only the continuation is touched from elsewhere.
final class RequestExchange: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.mDNSShark", category: "RequestSender")
    private static let certificateErrors: Set<Int> = [
        NSURLErrorServerCertificateUntrusted, NSURLErrorServerCertificateHasBadDate,
        NSURLErrorServerCertificateHasUnknownRoot, NSURLErrorServerCertificateNotYetValid
    ]

    private let target: RequestTargetPolicy.Target
    private let method: String
    private let trust: @Sendable (String, Int) -> String?
    private let bodyCap: Int
    private let state = OSAllocatedUnfairLock<State>(uncheckedState: .idle)

    /// A cancelled task can finish before anyone waits for it, so the outcome is kept until then.
    private enum State {
        case idle, done
        case waiting(CheckedContinuation<RequestSender.Outcome, Never>)
        case finished(RequestSender.Outcome)
    }

    private var response: HTTPURLResponse?
    private var body = Data()
    private var bodyLength = 0
    private var stoppedAtLogin = false
    private var metrics: URLSessionTaskMetrics?
    private var certificateHash: String?
    private var certificateSummary: String?

    init(target: RequestTargetPolicy.Target, method: String, trust: @escaping @Sendable (String, Int) -> String?, bodyCap: Int) {
        self.target = target
        self.method = method
        self.trust = trust
        self.bodyCap = bodyCap
    }

    func start(_ continuation: CheckedContinuation<RequestSender.Outcome, Never>) {
        let outcome: RequestSender.Outcome? = state.withLockUnchecked { state in
            guard case .finished(let outcome) = state else {
                state = .waiting(continuation)
                return nil
            }
            state = .done
            return outcome
        }
        if let outcome { continuation.resume(returning: outcome) }
    }

    func finish(_ outcome: RequestSender.Outcome) {
        let waiting: CheckedContinuation<RequestSender.Outcome, Never>? = state.withLockUnchecked { state in
            switch state {
            case .idle: state = .finished(outcome)
            case .waiting(let continuation):
                state = .done
                return continuation
            case .finished, .done: break
            }
            return nil
        }
        waiting?.resume(returning: outcome)
    }

    // MARK: URLSession

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let space = challenge.protectionSpace
        if [NSURLAuthenticationMethodHTTPBasic, NSURLAuthenticationMethodHTTPDigest, NSURLAuthenticationMethodNTLM,
            NSURLAuthenticationMethodNegotiate].contains(space.authenticationMethod) {
            return answerLogin(challenge, completionHandler)
        }
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust, let serverTrust = space.serverTrust, !space.isProxy(),
              RequestTargetPolicy.canonicalHost(space.host) == target.host, space.port == target.port else {
            return completionHandler(.performDefaultHandling, nil)
        }
        noteCertificate(serverTrust)
        if RequestSender.accepts(host: target.host, approved: trust(target.host, target.port), presented: certificateHash) {
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    /// iOS repeats the request after a 401 even with no login to offer. A method that can change data stops here instead,
    /// which costs the body of the 401; a login typed into the URL is still used once.
    private func answerLogin(_ challenge: URLAuthenticationChallenge,
                             _ completionHandler: (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let hasLogin = challenge.proposedCredential?.hasPassword == true && challenge.previousFailureCount == 0
        guard !hasLogin, !SendConfirmation.safeMethods.contains(method), let refusal = challenge.failureResponse as? HTTPURLResponse else {
            return completionHandler(.performDefaultHandling, nil)
        }
        response = refusal
        stoppedAtLogin = true
        completionHandler(.cancelAuthenticationChallenge, nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        // A multipart stream reports each part as a new response; the first one has the server's own headers.
        if self.response == nil { self.response = response as? HTTPURLResponse }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        bodyLength += data.count
        if body.count < bodyCap { body.append(data.prefix(bodyCap - body.count)) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        self.metrics = metrics
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let error = stoppedAtLogin ? nil : error
        let outcome = RequestSender.Outcome(response: record(), error: error.map(sendError))
        let status = response?.statusCode ?? 0, code = (error as NSError?)?.code ?? 0
        Self.logger.info("\(self.method, privacy: .public) \(self.target.host, privacy: .private(mask: .hash)) status \(status, privacy: .public) error \(code, privacy: .public)")
        finish(outcome)
    }

    // MARK: results

    private func noteCertificate(_ serverTrust: SecTrust) {
        certificateHash = TrustStore.sha256(of: serverTrust)
        certificateSummary = TrustStore.leaf(of: serverTrust).flatMap { X509Summary.make($0) }.map(Self.summary)
    }

    /// "router.example, valid 2026-01-01 to 2029-01-01", in UTC.
    private static func summary(_ certificate: TLSCertificateSummary) -> String {
        let name = certificate.subjectCN ?? certificate.sans.first ?? "No name"
        guard let from = certificate.notBefore, let until = certificate.notAfter else { return name }
        let day = Date.ISO8601FormatStyle().year().month().day()
        return "\(name), valid \(from.formatted(day)) to \(until.formatted(day))"
    }

    private func sendError(_ error: Error) -> RequestSender.SendError {
        let error = error as NSError
        guard error.domain == NSURLErrorDomain else { return .transport(code: error.code, text: error.localizedDescription) }
        switch error.code {
        case NSURLErrorCancelled: return .cancelled
        case NSURLErrorDataLengthExceedsMaximum: return .bodyTooLarge
        case let code where Self.certificateErrors.contains(code):
            // iOS puts the trust object in the error too, for a failure that came without a challenge.
            if certificateHash == nil, let value = error.userInfo[NSURLErrorFailingURLPeerTrustErrorKey] as CFTypeRef?,
               CFGetTypeID(value) == SecTrustGetTypeID() {
                noteCertificate(unsafeDowncast(value, to: SecTrust.self))
            }
            return .untrustedCertificate(host: target.host, port: target.port, sha256: certificateHash, summary: certificateSummary,
                                         canApprove: certificateHash != nil && RequestTargetPolicy.isLocal(target.host))
        default:
            return .transport(code: error.code, text: RequestSender.text(
                code: error.code, method: method, host: target.host, responseStarted: response != nil, fallback: error.localizedDescription))
        }
    }

    private func record() -> ResponseRecord? {
        guard let response else { return nil }
        let last = metrics?.transactionMetrics.last
        let length = stoppedAtLogin ? Self.announcedLength(response) : bodyLength
        return ResponseRecord(
            status: response.statusCode, httpVersion: last?.networkProtocolName, headers: Self.fields(response.allHeaderFields),
            body: body.isEmpty ? nil : body, bodyLength: length, bodyTruncated: length.map { $0 > body.count } ?? true,
            asSentHeaders: Self.fields(last?.request.allHTTPHeaderFields ?? [:]), timing: timing(last),
            serverCertificateSHA256: certificateHash, finishedAt: Date())
    }

    /// Nil when the server did not say, or gave the size before decoding.
    private static func announcedLength(_ response: HTTPURLResponse) -> Int? {
        guard response.expectedContentLength >= 0, response.value(forHTTPHeaderField: "Content-Encoding") == nil else { return nil }
        return Int(response.expectedContentLength)
    }

    private func timing(_ last: URLSessionTaskTransactionMetrics?) -> ResponseTiming {
        func span(_ from: Date?, _ until: Date?) -> TimeInterval? {
            guard let from, let until else { return nil }
            return max(0, until.timeIntervalSince(from))
        }
        return ResponseTiming(
            total: metrics?.taskInterval.duration, dns: span(last?.domainLookupStartDate, last?.domainLookupEndDate),
            connect: span(last?.connectStartDate, last?.secureConnectionStartDate ?? last?.connectEndDate),
            tls: span(last?.secureConnectionStartDate, last?.secureConnectionEndDate),
            firstByte: span(last?.requestStartDate, last?.responseStartDate))
    }

    private static func fields(_ headers: [AnyHashable: Any]) -> [HeaderField] {
        headers.map { HeaderField(name: "\($0.key)", value: "\($0.value)") }.sorted { $0.name.lowercased() < $1.name.lowercased() }
    }
}
