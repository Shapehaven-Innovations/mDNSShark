import Foundation
import DeviceFingerprint
import Network

/// What a device answered to one request, also when the answer was a refusal or broke off.
struct LANReply {
    let url: URL
    let data: Data
    let status: Int?
    let headers: [(name: String, value: String)]
    /// Why `data` is not the whole body, nil when it is.
    let incomplete: String?
    /// The first line as received.
    var statusLine: String?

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

/// One HTTP request of the scanner to a device on the local network. Read from the connection itself: `URLSession` loses a body that
/// arrives with the close, and rewrites header names. A redirect is an answer like any other, so nothing leads off the network.
enum LANFetch {
    /// Device descriptions are a few KB; of a longer reply only the start is kept, so it cannot fill the memory.
    static let maxBytes = 262_144
    /// The request's own timeout only counts silence, so this ends a reply that never stops.
    static let longest: TimeInterval = 15

    static func data(for request: URLRequest) async throws -> LANReply {
        try Task.checkCancellation()
        guard let url = request.url, let host = url.host?.replacingOccurrences(of: "%25", with: "%"), let scheme = url.scheme?.lowercased(), ["http", "https"].contains(scheme),
              let port = UInt16(exactly: url.servicePort).flatMap(NWEndpoint.Port.init(rawValue:)) else { throw URLError(.badURL) }
        let parameters: NWParameters = scheme == "https" ? .tls : .tcp
        let probe = ScanTrafficLedger.shared.record(ip: host, port: Int(port.rawValue), isDirect: ScanRoute.shared.apply(to: parameters))
        let exchange = LANExchange(NWConnection(host: NWEndpoint.Host(host), port: port, using: parameters), request: bytes(of: request), silence: request.timeoutInterval, probe: probe)
        let reader = await withTaskCancellationHandler { await withCheckedContinuation { exchange.start($0) } } onCancel: { exchange.cancel() }
        try Task.checkCancellation()
        guard !reader.data.isEmpty else { throw URLError(.cannotConnectToHost) }
        let (head, body) = reader.reply
        return LANReply(url: url, data: body, status: head.statusCode, headers: head.lines, incomplete: reader.incomplete, statusLine: head.statusLine)
    }

    /// The request as sent. A URL holds no line break, so a device's `LOCATION` cannot add a header.
    static func bytes(of request: URLRequest) -> Data {
        guard let url = request.url, let host = url.host else { return Data() }
        let path = url.path(percentEncoded: true), query = url.query(percentEncoded: true).map { "?\($0)" } ?? "", address = host.prefix { $0 != "%" }
        var lines = ["\(request.httpMethod ?? "GET") \(path.isEmpty ? "/" : path)\(query) HTTP/1.1",
                     "Host: \(address.contains(":") ? "[\(address)]" : String(address))\(url.port.map { ":\($0)" } ?? "")", "Accept: */*", "Connection: close"]
        lines += (request.allHTTPHeaderFields ?? [:]).sorted { $0.key < $1.key }.map { "\($0.key): \($0.value)" }
        if let body = request.httpBody { lines.append("Content-Length: \(body.count)") }
        return Data((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8) + (request.httpBody ?? Data())
    }
}

/// Sends one request and reads until the reply is whole, the other side closes or `silence` has passed. All state stays on `queue`.
private final class LANExchange: @unchecked Sendable {
    private let connection: NWConnection, request: Data, silence: TimeInterval, probe: Int?
    private let queue = DispatchQueue(label: "LANExchange")
    private var reader = HTTPReplyReader(maxBytes: LANFetch.maxBytes)
    private var waiting: CheckedContinuation<HTTPReplyReader, Never>?
    private var isReady = false, isFinished = false
    /// Tells a silence timer whether anything came after it was set.
    private var pieces = 0

    init(_ connection: NWConnection, request: Data, silence: TimeInterval, probe: Int?) {
        (self.connection, self.request, self.silence, self.probe) = (connection, request, silence, probe)
    }

    func start(_ continuation: CheckedContinuation<HTTPReplyReader, Never>) {
        queue.async { [self] in
            guard !isFinished else { return continuation.resume(returning: reader) }
            waiting = continuation
            connection.stateUpdateHandler = { [self] in changed(to: $0) }
            connection.start(queue: queue)
            waitForPiece()
            queue.asyncAfter(deadline: .now() + LANFetch.longest) { [weak self] in self?.finish(.timedOut) }
        }
    }

    func cancel() { queue.async { [self] in finish(.closedEarly) } }

    private func changed(to state: NWConnection.State) {
        ScanTrafficLedger.shared.setLocalPort(connection.localPort, of: probe)
        switch state {
        case .ready:
            isReady = true
            connection.send(content: request, completion: .contentProcessed { _ in })
            read()
        // Once connected, the read ends by itself and first hands over what had arrived.
        case .failed, .waiting: if !isReady { finish(.closedEarly) }
        default: break
        }
    }

    private func read() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [self] chunk, _, isComplete, error in
            guard !isFinished else { return }
            if reader.add(chunk ?? Data(), isComplete: isComplete) == .done { return finish(nil) }
            if error != nil { return finish(.closedEarly) }
            waitForPiece()
            read()
        }
    }

    private func waitForPiece() {
        pieces += 1
        queue.asyncAfter(deadline: .now() + silence) { [weak self, pieces] in if self?.pieces == pieces { self?.finish(.timedOut) } }
    }

    /// `end` is nil when the reader itself said it is done.
    private func finish(_ end: HTTPReplyReader.End?) {
        guard !isFinished else { return }
        isFinished = true
        if let end { reader.stop(end) }
        connection.stateUpdateHandler = nil
        connection.cancel()
        waiting?.resume(returning: reader)
        waiting = nil
    }
}
