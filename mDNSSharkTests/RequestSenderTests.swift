import CryptoKit
import Foundation
import Network
import Security
import Testing
@testable import mDNSShark

/// A small HTTP/1.1 server on a loopback port. It answers each request with the bytes from `reply`, or keeps it waiting when that is nil.
private final class FakeHTTPServer: @unchecked Sendable {
    private let listener: NWListener
    private let reply: @Sendable (String) -> Data?
    private let queue = DispatchQueue(label: "FakeHTTPServer")
    private var seen: [String] = []
    private var connections: [NWConnection] = []

    init(parameters: NWParameters = .tcp, reply: @escaping @Sendable (String) -> Data?) throws {
        self.reply = reply
        listener = try NWListener(using: parameters, on: .any)
        listener.newConnectionHandler = { [weak self] connection in
            guard let self else { return }
            connections.append(connection)
            connection.start(queue: queue)
            read(connection, Data())
        }
    }

    func start() async throws -> Int {
        let states = AsyncStream<NWListener.State> { continuation in
            listener.stateUpdateHandler = { continuation.yield($0) }
            listener.start(queue: queue)
        }
        for await state in states {
            switch state {
            case .ready: return Int(try #require(listener.port).rawValue)
            case .failed(let error): throw error
            default: continue
            }
        }
        throw CancellationError()
    }

    private func read(_ connection: NWConnection, _ buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            let buffer = buffer + (data ?? Data())
            let text = String(bytes: buffer, encoding: .utf8) ?? ""
            if let end = text.range(of: "\r\n\r\n") {
                let length = text.lowercased().components(separatedBy: "content-length: ").dropFirst().first.flatMap { Int($0.prefix { $0.isNumber }) } ?? 0
                if text[end.upperBound...].utf8.count >= length {
                    seen.append(text)
                    if let answer = reply(text) { connection.send(content: answer, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in }) }
                    return
                }
            }
            if error == nil, !isComplete { read(connection, buffer) }
        }
    }

    var requests: [String] { queue.sync { seen } }
    func stop() { listener.cancel(); queue.sync { connections.forEach { $0.cancel() } } }
}

private func http(_ status: String, _ headers: [String] = [], _ body: Data = Data()) -> Data {
    Data((["HTTP/1.1 \(status)", "Content-Length: \(body.count)", "Connection: close"] + headers).joined(separator: "\r\n").utf8) + Data("\r\n\r\n".utf8) + body
}

/// These send plain HTTP to 127.0.0.1, so they also fail when `NSAllowsLocalNetworking` leaves Info.plist.
@Suite("Sending a request", .serialized, .timeLimit(.minutes(1)))
struct RequestSenderTests {
    private func request(_ port: Int, _ path: String = "/", method: String = "GET", scheme: String = "http", headers: [HeaderField] = [], body: String? = nil) throws -> URLRequest {
        try QueryEditor.buildRequest(RequestDraft(method: method, url: "\(scheme)://127.0.0.1:\(port)\(path)", headers: headers, body: body), blockedAddresses: [])
    }

    private func value(_ name: String, in headers: [HeaderField]?) -> String? { headers?.first { $0.name.lowercased() == name.lowercased() }?.value }

    @Test func getReceivesStatusHeadersBodyAndTiming() async throws {
        let server = try FakeHTTPServer { _ in http("200 OK", ["X-Test: 1"], Data("hello".utf8)) }
        defer { server.stop() }
        let outcome = await RequestSender(trust: { _, _ in nil }).send(try request(try await server.start(), "/a?b=1"))
        #expect(outcome.error == nil)
        let response = try #require(outcome.response)
        #expect(response.status == 200)
        #expect(value("x-test", in: response.headers) == "1")
        #expect(response.body == Data("hello".utf8))
        #expect(response.bodyLength == 5)
        #expect(!response.bodyTruncated)
        #expect(response.httpVersion == "http/1.1")
        #expect(try #require(response.timing.total) > 0)
        #expect(response.timing.firstByte != nil)
        #expect(response.timing.tls == nil)
        #expect(response.serverCertificateSHA256 == nil)
        #expect(value("User-Agent", in: response.asSentHeaders) != nil)
        #expect(server.requests.first?.hasPrefix("GET /a?b=1 HTTP/1.1\r\n") == true)
    }

    @Test func redirectIsDeliveredNotFollowed() async throws {
        let server = try FakeHTTPServer { _ in http("302 Found", ["Location: /next", "X-Test: 1"], Data("moved".utf8)) }
        defer { server.stop() }
        let outcome = await RequestSender(trust: { _, _ in nil }).send(try request(try await server.start()))
        #expect(outcome.error == nil)
        #expect(outcome.response?.status == 302)
        #expect(value("Location", in: outcome.response?.headers) == "/next")
        #expect(value("X-Test", in: outcome.response?.headers) == "1")
        #expect(outcome.response?.body == Data("moved".utf8))
        #expect(server.requests.count == 1)
    }

    @Test func bodyCapTruncatesAndCountsTrueLength() async throws {
        let server = try FakeHTTPServer { _ in http("200 OK", [], Data(repeating: 0x61, count: 2 << 20)) }
        defer { server.stop() }
        let outcome = await RequestSender(trust: { _, _ in nil }, bodyCap: 1024).send(try request(try await server.start()))
        #expect(outcome.response?.body?.count == 1024)
        #expect(outcome.response?.bodyLength == 2 << 20)
        #expect(outcome.response?.bodyTruncated == true)
    }

    @Test func postSendsBodyAndCustomHeader() async throws {
        let server = try FakeHTTPServer { _ in http("201 Created") }
        defer { server.stop() }
        let headers = [HeaderField(name: "X-Custom", value: "abc"), HeaderField(name: "Authorization", value: "Bearer t"), HeaderField(name: "Cookie", value: "a=1")]
        let outcome = await RequestSender(trust: { _, _ in nil }).send(try request(try await server.start(), method: "POST", headers: headers, body: "{\"a\":1}"))
        #expect(outcome.response?.status == 201)
        #expect(outcome.response?.body == nil)
        let sent = try #require(server.requests.first)
        #expect(sent.hasPrefix("POST / HTTP/1.1\r\n"))
        for line in ["X-Custom: abc", "Authorization: Bearer t", "Cookie: a=1"] { #expect(sent.contains(line)) }
        #expect(sent.hasSuffix("\r\n\r\n{\"a\":1}"))
        #expect(value("X-Custom", in: outcome.response?.asSentHeaders) == "abc")
    }

    @Test func connectionRefusedMapsToText() async throws {
        let server = try FakeHTTPServer { _ in nil }
        let port = try await server.start()
        server.stop()
        try await Task.sleep(for: .milliseconds(200))
        let outcome = await RequestSender(trust: { _, _ in nil }).send(try request(port))
        #expect(outcome.response == nil)
        #expect(outcome.error == .transport(code: NSURLErrorCannotConnectToHost, text: "Connection refused"))
    }

    @Test func cookiesAreNotStoredBetweenSends() async throws {
        let server = try FakeHTTPServer { _ in http("200 OK", ["Set-Cookie: a=1; Path=/"]) }
        defer { server.stop() }
        let sender = RequestSender(trust: { _, _ in nil })
        let port = try await server.start()
        #expect(value("Set-Cookie", in: await sender.send(try request(port)).response?.headers) == "a=1; Path=/")
        #expect(await sender.send(try request(port)).response?.status == 200)
        #expect(server.requests.count == 2)
        #expect(!server.requests.contains { $0.lowercased().contains("\r\ncookie:") })
    }

    @Test func basicAuthChallengeIsShownAsTheResponse() async throws {
        let server = try FakeHTTPServer { _ in http("401 Unauthorized", ["WWW-Authenticate: Basic realm=\"cam\""], Data("no".utf8)) }
        defer { server.stop() }
        let outcome = await RequestSender(trust: { _, _ in nil }).send(try request(try await server.start()))
        #expect(outcome.response?.status == 401)
        // iOS itself asks twice here, so the number of requests is not checked for GET.
        #expect(outcome.response?.body == Data("no".utf8))
    }

    @Test func postRefusedWith401IsSentOnlyOnce() async throws {
        let server = try FakeHTTPServer { _ in http("401 Unauthorized", ["WWW-Authenticate: Basic realm=\"cam\""], Data("no".utf8)) }
        defer { server.stop() }
        let outcome = await RequestSender(trust: { _, _ in nil }).send(try request(try await server.start(), method: "POST", body: "x"))
        #expect(outcome.error == nil)
        #expect(outcome.response?.status == 401)
        #expect(value("WWW-Authenticate", in: outcome.response?.headers) != nil)
        #expect(outcome.response?.body == nil)
        #expect(outcome.response?.bodyLength == 2)
        #expect(outcome.response?.bodyTruncated == true)
        #expect(server.requests.count == 1)
    }

    @Test func refusedPostWithAChunkedBodySaysTheLengthIsUnknown() async throws {
        let server = try FakeHTTPServer { _ in
            Data("HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\nWWW-Authenticate: Basic realm=\"cam\"\r\nConnection: close\r\n\r\n2\r\nno\r\n0\r\n\r\n".utf8)
        }
        defer { server.stop() }
        let outcome = await RequestSender(trust: { _, _ in nil }).send(try request(try await server.start(), method: "POST", body: "x"))
        let response = try #require(outcome.response)
        #expect(response.status == 401)
        #expect(response.bodyLength == nil)
        #expect(response.bodyTruncated)
    }

    @Test func loginTypedInTheURLAnswersTheChallenge() async throws {
        let server = try FakeHTTPServer { text in
            text.contains("Authorization: Basic dTpw") ? http("200 OK") : http("401 Unauthorized", ["WWW-Authenticate: Basic realm=\"cam\""])
        }
        defer { server.stop() }
        let draft = RequestDraft(method: "GET", url: "http://u:p@127.0.0.1:\(try await server.start())/")
        let outcome = await RequestSender(trust: { _, _ in nil }).send(try QueryEditor.buildRequest(draft, blockedAddresses: []))
        #expect(outcome.response?.status == 200)
    }

    @Test func connectionLostDuringTheBodyKeepsWhatArrived() async throws {
        // Longer than the few hundred bytes iOS holds back to guess the content type.
        let part = Data(repeating: 0x61, count: 8_192)
        let server = try FakeHTTPServer { _ in Data("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10000\r\n\r\n".utf8) + part }
        defer { server.stop() }
        let outcome = await RequestSender(trust: { _, _ in nil }).send(try request(try await server.start()))
        #expect(outcome.response?.status == 200)
        #expect(outcome.response?.body == part)
        #expect(outcome.error != nil)
    }

    // MARK: cancellation and lifetime

    @Test func cancellingTheTaskCancelsTheRequest() async throws {
        let server = try FakeHTTPServer { _ in nil }
        defer { server.stop() }
        let request = try request(try await server.start())
        let task = Task { await RequestSender(trust: { _, _ in nil }).send(request) }
        while server.requests.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        task.cancel()
        let outcome = await task.value
        #expect(outcome.error == .cancelled)
        #expect(outcome.response == nil)
    }

    @Test func outcomeThatArrivesBeforeTheWaitIsDelivered() async throws {
        let target = try #require(RequestTargetPolicy.target(urlString: "http://127.0.0.1/"))
        let exchange = RequestExchange(target: target, method: "GET", trust: { _, _ in nil }, bodyCap: 1)
        exchange.finish(RequestSender.Outcome(error: .cancelled))
        exchange.finish(RequestSender.Outcome(error: .bodyTooLarge))
        let outcome = await withCheckedContinuation { exchange.start($0) }
        #expect(outcome.error == .cancelled)
    }

    /// A continuation resumed twice traps and one never resumed hangs, so finishing is the check.
    @Test func cancellingAtAnyMomentFinishesOnce() async throws {
        let server = try FakeHTTPServer { _ in http("200 OK") }
        defer { server.stop() }
        let request = try request(try await server.start())
        for step in 0..<40 {
            let task = Task { await RequestSender(trust: { _, _ in nil }).send(request) }
            if step > 0 { try await Task.sleep(for: .microseconds(step * 150)) }
            task.cancel()
            let outcome = await task.value
            #expect(outcome.error == .cancelled || outcome.response?.status == 200)
        }
    }

    /// The delegate holds the trust closure, so the token lives exactly as long as the session keeps its delegate.
    @Test func sessionReleasesItsDelegateAfterTheSend() async throws {
        final class Token: Sendable {}
        let server = try FakeHTTPServer { _ in http("200 OK") }
        defer { server.stop() }
        weak var token: Token?
        let request = try request(try await server.start())
        do {
            let held = Token()
            token = held
            _ = await RequestSender(trust: { [held] _, _ in withExtendedLifetime(held) { nil } }).send(request)
        }
        for _ in 0..<200 where token != nil { try await Task.sleep(for: .milliseconds(10)) }
        #expect(token == nil)
    }

    // MARK: certificates

    @Test func acceptsOnlyTheExactFingerprintOnALocalHost() {
        #expect(RequestSender.accepts(host: "192.168.1.1", approved: "aa", presented: "aa"))
        #expect(!RequestSender.accepts(host: "192.168.1.1", approved: "aa", presented: "ab"))
        #expect(!RequestSender.accepts(host: "192.168.1.1", approved: nil, presented: "aa"))
        #expect(!RequestSender.accepts(host: "192.168.1.1", approved: nil, presented: nil))
        for host in ["example.com", "8.8.8.8", "134744072", "a..b"] { #expect(!RequestSender.accepts(host: host, approved: "aa", presented: "aa")) }
    }

    @Test func errorTextNamesTheLocalNetworkPermissionOnlyForLocalHosts() {
        func text(_ code: Int, _ host: String = "192.168.1.1", started: Bool = false, method: String = "GET") -> String {
            RequestSender.text(code: code, method: method, host: host, responseStarted: started, fallback: "other")
        }
        #expect(text(NSURLErrorNotConnectedToInternet).contains("Local Network"))
        #expect(text(NSURLErrorNotConnectedToInternet, "example.com") == "The phone is offline")
        #expect(text(NSURLErrorTimedOut) == "Timed out after 30 seconds")
        #expect(text(NSURLErrorTimedOut, started: true) == "The response did not finish in time")
        #expect(text(NSURLErrorSecureConnectionFailed) == "TLS handshake failed")
        #expect(text(-1) == "other")
        for method in ["GET", "HEAD"] { #expect(text(NSURLErrorNetworkConnectionLost, method: method).contains("more than once")) }
        #expect(text(NSURLErrorNetworkConnectionLost, method: "POST") == "other")
    }

    #if targetEnvironment(simulator)
    /// Runs `body` against a TLS server whose certificate iOS does not trust.
    private func withTLSServer(_ body: (_ port: Int, _ hash: String, _ server: FakeHTTPServer) async throws -> Void) async throws {
        let label = "requestsender.test"
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]
        let caKey = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let leafKey = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let ca = try X509CertBuilder.buildSelfSignedCA(cn: "Example CA", privateKey: caKey)
        let der = try X509CertBuilder.buildLeafCert(domain: "127.0.0.1", leafPublicKey: try #require(SecKeyCopyPublicKey(leafKey)), caPrivateKey: caKey,
                                                    issuer: try #require(X509CertBuilder.subjectName(fromCertificateDER: ca)))
        defer { KeychainStore.deleteLeafItems(domain: label) }
        try KeychainStore.saveLeafKey(leafKey, domain: label)
        try KeychainStore.saveLeafCert(try #require(SecCertificateCreateWithData(nil, der as CFData)), domain: label)
        let identity = try #require(KeychainStore.loadLeafIdentity(domain: label).flatMap(sec_identity_create))
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, identity)
        let server = try FakeHTTPServer(parameters: NWParameters(tls: tls)) { _ in http("200 OK", [], Data("secure".utf8)) }
        defer { server.stop() }
        try await body(try await server.start(), SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined(), server)
    }

    @Test func untrustedCertificateReportsHashAndSummaryAndSendsNothing() async throws {
        try await withTLSServer { port, hash, server in
            // An approval for the same host on another port, and one for another certificate, must not help.
            for wrong in [nil, String(repeating: "0", count: 64)] {
                let outcome = await RequestSender(trust: { $1 == port ? wrong : hash }).send(try request(port, scheme: "https"))
                #expect(outcome.response == nil)
                guard case .untrustedCertificate(let host, let failedPort, let sha256, let summary, let canApprove) = outcome.error else {
                    Issue.record("Unexpected error \(String(describing: outcome.error))")
                    return
                }
                #expect(host == "127.0.0.1")
                #expect(failedPort == port)
                #expect(sha256 == hash)
                #expect(summary?.hasPrefix("127.0.0.1, valid 20") == true)
                #expect(canApprove)
            }
            #expect(server.requests.isEmpty)
        }
    }

    @Test func approvedCertificateIsAcceptedAndRecorded() async throws {
        try await withTLSServer { port, hash, _ in
            let outcome = await RequestSender(trust: { $0 == "127.0.0.1" && $1 == port ? hash : nil }).send(try request(port, scheme: "https"))
            #expect(outcome.error == nil)
            #expect(outcome.response?.body == Data("secure".utf8))
            #expect(outcome.response?.serverCertificateSHA256 == hash)
            #expect(outcome.response?.timing.tls != nil)
        }
    }
    #endif
}
