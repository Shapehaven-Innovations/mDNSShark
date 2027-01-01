//
//  ScannedPort.swift
//  mDNSShark
//
//  Created by user on 4/7/25.
//


//
//  PortScannerView.swift
//  mDNSShark
//
//  Created by user on 4/5/25.
//  Updated for configurable timeout and banner retrieval per port.
//  Feature: TCP port scanner that identifies devices on the user's own network
//

import SwiftUI
import Network
import Security
import DeviceFingerprint

// Represents an open port and, if available, its banner.
struct ScannedPort: Identifiable {
    var id: Int { port }
    let port: Int
    let banner: String?
    /// The `Location` of a redirect answer from an HTTP port, as received.
    var redirectLocation: String? = nil
    var httpInfo: HTTPBannerInfo?
    var rtsp: RTSPReply?
    /// What a port that speaks first said, as received.
    var rawBanner: String?
    var certificate: TLSCertificateSummary?
    var tls: TLSSession?
    var ssh: SSHKexInit?
    /// The text an SSH server sent before its version line.
    var preamble: [String] = []
    /// Why the answer was not read to its end.
    var incomplete: String?
    /// Why the TLS handshake failed on a port that accepted the connection.
    var tlsError: String?
    /// The greeting as hex when it is not plain text.
    var bannerHex: String?
}

/// What the two sides of a TLS connection agreed on.
struct TLSSession: Equatable, Sendable {
    var version: String?
    var cipher: String?
    var alpn: String?

    init(_ metadata: sec_protocol_metadata_t) {
        let version = sec_protocol_metadata_get_negotiated_tls_protocol_version(metadata).rawValue, cipher = sec_protocol_metadata_get_negotiated_tls_ciphersuite(metadata).rawValue
        if version != 0 { self.version = [0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"][version] ?? String(format: "0x%04X", version) }
        if cipher != 0 { self.cipher = Self.ciphers[cipher] ?? String(format: "0x%04X", cipher) }
        alpn = sec_protocol_metadata_get_negotiated_protocol(metadata).map { String(cString: $0) }
    }

    /// The registered names of the ciphers iOS offers.
    private static let ciphers: [UInt16: String] = [
        0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA", 0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256", 0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
        0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", 0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", 0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", 0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", 0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
    ]
}

/// What the ports of one device did, beside the open ones.
struct PortStates: Equatable {
    /// Ports that actively refused the connection.
    var refused: [Int] = []
    /// Ports that never answered, as behind a firewall that drops connections.
    var timedOut: [Int] = []
    /// Ports that failed in another way, with the reason.
    var failed: [Int: String] = [:]
    /// Seconds until each port accepted or refused.
    var replyTimes: [Int: TimeInterval] = [:]

    static let reset = "Connection reset"

    static func text(_ error: NWError) -> String {
        switch error {
        case .posix(.ECONNRESET): return reset
        case .posix(.EHOSTUNREACH): return "Host unreachable"
        case .posix(.EHOSTDOWN): return "Host down"
        case .posix(let code): return "Error \(code.rawValue)"
        case .tls(let status): return "Error \(status)"
        case .dns(let code): return "Error \(code)"
        default: return "Error \((error as NSError).code)"
        }
    }

    /// True when the device itself answered, so its open ports are known.
    var hasAnswer: Bool { !refused.isEmpty || failed.values.contains(Self.reset) }

    /// The states of several addresses of one device.
    mutating func merge(_ other: PortStates) {
        refused = Set(refused).union(other.refused).sorted()
        timedOut = Set(timedOut).union(other.timedOut).sorted()
        failed.merge(other.failed) { first, _ in first }
        replyTimes.merge(other.replyTimes, uniquingKeysWith: min)
    }
}

/// What one probe set learned about a device's ports.
struct PortScanResult {
    var open: [ScannedPort] = []
    var states = PortStates()
    /// The fastest answer to a connection attempt, in seconds: an accept or a refusal, whichever came first.
    var replyTime: TimeInterval?
}

// A simple port scanner that uses NWConnection to check TCP ports and grab banner info.
class PortScanner {
    // A helper class to ensure a single completion for each connection.
    class Flag {
        private var completed = false
        private let queue = DispatchQueue(label: "FlagQueue")

        // Returns true only the first time it's called.
        func setCompleted() -> Bool {
            return queue.sync {
                if !completed {
                    completed = true
                    return true
                }
                return false
            }
        }
    }

    // Thread-safe latch recording whether a connection ever reached `.ready`.
    // Written from the connection's stateUpdateHandler callback context, read
    // from the timeout closure's context; those can run concurrently, hence
    // the same serial-queue-guarded pattern as `Flag`.
    private class ReadyTracker {
        private var ready = false
        private let queue = DispatchQueue(label: "ReadyTrackerQueue")

        func markReady() {
            queue.sync { ready = true }
        }

        func wasReady() -> Bool {
            queue.sync { ready }
        }
    }
    
    /// Collects what an SSH port says until its algorithm lists are complete; the timeout reads what came so far.
    final class SSHGreeting: @unchecked Sendable {
        private var reader = SSHReplyReader()
        private var sentVersion = false
        private let queue = DispatchQueue(label: "SSHGreetingQueue")

        /// True when there is nothing more to wait for.
        func add(_ chunk: Data?) -> Bool { queue.sync { reader.add(chunk ?? Data()) } }

        /// True once: when the server has named itself and may be waiting for the client's line.
        func shouldSendVersion() -> Bool {
            queue.sync {
                guard !sentVersion, reader.versionLine != nil else { return false }
                sentVersion = true
                return true
            }
        }

        func result(port: Int, end: HTTPReplyReader.End) -> ScannedPort {
            let reader = queue.sync { self.reader }
            let line = reader.versionLine ?? PortScanner.displayBanner(Data(reader.data.prefix(256)))
            return ScannedPort(port: port, banner: line, rawBanner: line, ssh: reader.algorithms, preamble: SSHKexInit.preamble(in: reader.data), incomplete: reader.incomplete(end),
                               bannerHex: reader.versionLine == nil ? PortScanner.hexBanner(reader.data) : nil)
        }
    }

    /// Collects what a port says on its own until it is silent, so a greeting sent in pieces is whole.
    private final class Greeting: @unchecked Sendable {
        static let maxBytes = 4_096
        private var data = Data()
        private var chunks = 0
        private var isCut = false
        private let queue = DispatchQueue(label: "GreetingQueue")

        /// `isFull` when nothing more is kept.
        func add(_ chunk: Data?) -> (isFull: Bool, chunks: Int) {
            queue.sync {
                let room = Self.maxBytes - data.count
                data.append((chunk ?? Data()).prefix(room))
                chunks += 1
                if data.count == Self.maxBytes { isCut = true }
                return (isCut, chunks)
            }
        }

        func isSilent(since chunks: Int) -> Bool { queue.sync { self.chunks == chunks } }

        /// Silence ends a greeting, so one that the timeout ended was still arriving.
        func result(port: Int, scanner: PortScanner, isTimedOut: Bool = false) -> ScannedPort {
            let (data, isCut) = queue.sync { (self.data, self.isCut) }
            let banner = scanner.listenBanner(port: port, data: data)
            return ScannedPort(port: port, banner: banner, rawBanner: banner ?? PortScanner.displayBanner(data),
                               incomplete: isCut ? "Cut at 4 KB" : isTimedOut && !data.isEmpty ? "Ended at the timeout" : nil, bannerHex: PortScanner.hexBanner(data))
        }
    }

    /// Collects a web or RTSP answer until it is complete, silent or out of time; the timeout and a lost connection read what came so far.
    private final class HTTPAnswer: @unchecked Sendable {
        private var reader = HTTPReplyReader()
        private var chunks = 0
        private let queue = DispatchQueue(label: "HTTPAnswerQueue")

        /// The count tells a silence timer whether anything came after it was set.
        func add(_ chunk: Data?, isComplete: Bool) -> (need: HTTPReplyReader.Need, chunks: Int) {
            queue.sync {
                chunks += 1
                return (reader.add(chunk ?? Data(), isComplete: isComplete), chunks)
            }
        }

        func isSilent(since chunks: Int) -> Bool { queue.sync { self.chunks == chunks } }

        /// `end` is nil when the reader itself said it is done.
        func result(port: Int, end: HTTPReplyReader.End?, certificate: TLSCertificateSummary?, isRTSP: Bool) -> ScannedPort {
            let reader = queue.sync {
                if let end { self.reader.stop(end) }
                return self.reader
            }
            let data = reader.data
            guard !data.isEmpty else { return ScannedPort(port: port, banner: nil, certificate: certificate) }
            if isRTSP {
                let reply = RTSPReply.parse(data), banner = PortScanner.rtspBanner(from: data)
                return ScannedPort(port: port, banner: reply?.bannerText ?? banner.map { String($0.prefix(PortScanner.guessedBytes)) }, rtsp: reply, rawBanner: banner,
                                   incomplete: reader.incomplete, bannerHex: reply == nil ? PortScanner.hexBanner(data) : nil)
            }
            let info = HTTPBannerParser.parse(data)
            // Only the start is searched for a maker, so a name deep in a page or script does not count.
            return ScannedPort(port: port, banner: PortScanner.httpBannerString(from: Data(data.prefix(PortScanner.guessedBytes)), info: info),
                               redirectLocation: info?.redirectLocation, httpInfo: info,
                               certificate: certificate, incomplete: reader.incomplete)
        }
    }

    private static let guessedBytes = 8_192

    /// Holds what the TLS callback saw, the session also when its certificate cannot be read, until the port's result is recorded on another queue.
    private final class CertificateBox: @unchecked Sendable {
        private var stored: (TLSCertificateSummary?, TLSSession?) = (nil, nil)
        private let queue = DispatchQueue(label: "CertificateBoxQueue")
        var value: TLSCertificateSummary? { queue.sync { stored.0 } }
        var session: TLSSession? { queue.sync { stored.1 } }
        func set(_ certificate: TLSCertificateSummary?, _ session: TLSSession) { queue.sync { stored = (certificate, session) } }
    }

    /// Ports worth checking specifically because they're where UniFi gear
    /// and common LAN devices expose identifying services: 22 SSH, 80/443
    /// HTTP(S), 8080/8443 UniFi inform/classic-controller, 23 telnet, 6789
    /// UniFi speed test, 7442/7447 UniFi Protect, and 53 DNS, which nearly
    /// every router and hotspot answers even when it filters everything else.
    static let uniFiRelevantPorts = [22, 80, 443, 8080, 8443, 23, 6789, 7442, 7447, 53]

    /// Camera ports scanned on every on-subnet host: 554 RTSP gets one OPTIONS request, and 8000 is only listened on.
    static let cameraProbePorts = [554, 8000]

    /// File sharing and remote control services: 21 FTP and 5900 VNC greet on their own, so their greeting is read.
    static let exposedServicePorts = [21, 139, 445, 3389, 5800, 5900]
    /// NetBIOS, SMB, RDP and the VNC web page wait for the client, so the scanner only connects, sends nothing and closes at once.
    static let silentServicePorts = [139, 445, 3389, 5800, appleSyncPort]
    /// iPhones and iPads listen here while awake, which names an Apple device that is otherwise silent.
    static let appleSyncPort = 62078

    /// What usually answers on each port, for the list of checked ports.
    static let serviceNames = [21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS", 443: "HTTPS", 445: "SMB", 554: "RTSP",
                               3389: "RDP", 5800: "VNC web page", 5900: "VNC", 6789: "UniFi speed test", 7442: "UniFi Protect", 7447: "UniFi Protect",
                               8000: "Hikvision control", 8080: "HTTP alternate", 8443: "HTTPS alternate", appleSyncPort: "Apple device sync"]

    /// The ports for one host: the always set, plus the connect-only camera ports (no bytes written) only when the host already
    /// looks like a camera. Every other host is never scanned on those ports.
    static func ports(cameraHint: Bool) -> [Int] {
        uniFiRelevantPorts + cameraProbePorts + exposedServicePorts + [appleSyncPort] + (cameraHint ? CameraPortBanner.connectOnlyPorts : [])
    }

    private let sshPort: Int
    private let rtspPort: Int
    private let hikvisionControlPort: Int
    private let connectOnlyPorts: Set<Int>
    private let httpPorts: Set<Int>
    private let tlsPorts: Set<Int>

    /// The defaults are the production ports; tests pass loopback ports so no fixed port is ever bound.
    init(sshPort: Int = 22, rtspPort: Int = 554, hikvisionControlPort: Int = 8000, connectOnlyPorts: Set<Int> = Set(CameraPortBanner.connectOnlyPorts + PortScanner.silentServicePorts),
         httpPorts: Set<Int> = PortScanner.httpPlainPorts, tlsPorts: Set<Int> = PortScanner.httpTLSPorts) {
        self.sshPort = sshPort
        self.rtspPort = rtspPort
        self.hikvisionControlPort = hikvisionControlPort
        self.connectOnlyPorts = connectOnlyPorts
        self.httpPorts = httpPorts
        self.tlsPorts = tlsPorts
    }

    /// Banner for a port that speaks first. The control port is matched on the raw bytes before any String conversion.
    func listenBanner(port: Int, data: Data?) -> String? {
        guard let data, !data.isEmpty else { return nil }
        if port == hikvisionControlPort, let label = CameraPortBanner.label(port8000: data) { return label }
        return String(data: data, encoding: .utf8)
    }

    /// The banner as text for display. SSH can send binary key data right after its greeting line, so then only that line is kept.
    static func displayBanner(_ data: Data?) -> String? {
        guard let data, !data.isEmpty else { return nil }
        if let text = String(data: data, encoding: .utf8) { return text }
        let line = data.prefix { $0 >= 0x20 && $0 < 0x7F }
        return line.isEmpty ? nil : String(data: line, encoding: .utf8)
    }

    /// The bytes as "ff fd 01" when they are not plain text, nil when the banner shows all of them.
    static func hexBanner(_ data: Data) -> String? {
        let isText = String(data: data, encoding: .utf8) != nil && !data.contains { $0 < 0x20 && ![0x09, 0x0A, 0x0D].contains($0) || $0 == 0x7F }
        return isText ? nil : HTTPBannerParser.hex(data)
    }

    /// The `tlsError` of a port that accepted the connection and never answered the handshake.
    static let silentTLS = "No answer"

    /// "-9806 connection closed via error": the status and Apple's text for it.
    static func tlsText(_ error: NWError) -> String {
        guard case .tls(let status) = error else { return PortStates.text(error) }
        return [String(status), SecCopyErrorMessageString(status, nil) as String?].compactMap { $0 }.joined(separator: " ")
    }

    /// The RTSP reply as literal banner text; a reply that is not RTSP falls back to its decoded bytes.
    static func rtspBanner(from data: Data?) -> String? {
        guard let data, !data.isEmpty else { return nil }
        if let reply = RTSPReply.parse(data) { return reply.bannerText }
        return String(data: data.prefix(RTSPReply.maxParsedBytes), encoding: .utf8)
    }

    /// Plaintext-HTTP-shaped ports: we speak the request, plaintext TCP.
    static let httpPlainPorts: Set<Int> = [80, 8080]
    /// HTTPS-shaped ports: same request, but over a TLS session.
    static let httpTLSPorts: Set<Int> = [443, 8443]
    // Only the two sets above are sent a request. 22/23/6789/7442/7447 are left out: SSH (sent a version line at most) and telnet speak first, and
    // the UniFi-specific ports use an unknown/proprietary protocol that isn't safe to guess at.

    /// Builds the `NWParameters` for one port: plain TCP for everything
    /// except the HTTPS-shaped ports, which need an actual TLS handshake
    /// before an HTTP request means anything.
    private static func connectionParameters(tls: Bool, ip: String,
                                             certificateSink: @escaping @Sendable (TLSCertificateSummary?, TLSSession) -> Void) -> NWParameters {
        guard tls else { return .tcp }

        // Defense in depth: this method's only current caller (`scan`) is
        // only ever reached via DeviceEnrichmentCoordinator.enrich, which
        // already refuses a non-LAN-local `ip` before firing any probe,
        // but the certificate-validation bypass below is dangerous enough
        // that it shouldn't depend on staying correct-by-convention at a
        // call site two files away. If `ip` isn't LAN-local, skip the
        // bypass entirely and fall back to NWProtocolTLS's default
        // (verifying) options, so a future caller that forgets the
        // upstream gate fails safe instead of silently trusting an
        // arbitrary certificate from off-LAN.
        guard SSDPDescriptionFetcher.isLANLocalAddress(ip) else {
            return NWParameters(tls: NWProtocolTLS.Options())
        }

        let tlsOptions = NWProtocolTLS.Options()
        // Certificate validation is intentionally disabled here. This is a
        // LAN-only banner-grab against a device the user explicitly chose
        // to scan; the goal is only "read back whatever this admin UI
        // sends", not to establish a trusted channel. Router/IoT admin
        // HTTPS UIs are overwhelmingly self-signed, so verifying the chain
        // would just make this fail against almost every real target. This
        // is not a trust decision about the connection's data (nothing
        // downstream treats the response as authenticated), so skipping
        // verification here does not weaken anything else in the app.
        sec_protocol_options_set_verify_block(
            tlsOptions.securityProtocolOptions,
            { metadata, _, complete in
                certificateSink(certificateSummary(metadata), TLSSession(metadata))
                complete(true)
            },
            DispatchQueue.global(qos: .userInitiated)
        )

        // A resumed session shows no certificate, so every handshake is a full one.
        sec_protocol_options_set_tls_resumption_enabled(tlsOptions.securityProtocolOptions, false)

        // Accept TLS 1.2, the minimum SecProtocolTypes still supports
        // (TLSv10/TLSv11 were deprecated in iOS 15) — many embedded/router
        // TLS-1.2-only stacks would otherwise fail the handshake.
        // TLS-1.0/1.1-only devices show the error.
        sec_protocol_options_set_min_tls_protocol_version(
            tlsOptions.securityProtocolOptions,
            .TLSv12
        )

        return NWParameters(tls: tlsOptions)
    }

    /// The certificate the device presented, with whether iOS trusts its chain. The answer is only shown, never used to refuse.
    private static func certificateSummary(_ metadata: sec_protocol_metadata_t) -> TLSCertificateSummary? {
        var chain: [SecCertificate] = []
        sec_protocol_metadata_access_peer_certificate_chain(metadata) { chain.append(sec_certificate_copy_ref($0).takeRetainedValue()) }
        guard let leaf = chain.first else { return nil }
        var trust: SecTrust?
        var verified: Bool?
        if SecTrustCreateWithCertificates(chain as CFArray, SecPolicyCreateSSL(true, nil), &trust) == errSecSuccess, let trust {
            // Off, so checking a home device's certificate never fetches anything from the internet.
            SecTrustSetNetworkFetchAllowed(trust, false)
            verified = SecTrustEvaluateWithError(trust, nil)
        }
        var summary = X509Summary.make(leaf, verifiedBySystem: verified)
        summary?.chain = chain.dropFirst().compactMap { X509Summary.make($0) }
        return summary
    }

    /// Turns whatever bytes came back from an HTTP-shaped port into a
    /// banner string for `guessFromBanner`'s substring matching. Leads with
    /// the parsed Server/Title/WWW-Authenticate realm (readable, and often
    /// the whole answer), only widening to the full raw page body when
    /// that narrow text alone doesn't already identify a manufacturer or
    /// OS. Blending in the raw body unconditionally would widen every
    /// vendor substring check (including risky ones like a bare "asus") to
    /// arbitrary page content (a JS bundle URL, ad script, or footer text
    /// that happens to contain a vendor's name) for every device, not just
    /// the ones that actually need it. Confirmed on real hardware: a
    /// GL.iNet GL-MT6000 reports a fully generic `Server: nginx/1.26.1` and
    /// `<title>Admin Panel</title>` (narrow guess finds nothing), with its
    /// only identifying string ("gl-ui", GL.iNet's own admin-UI product
    /// name) sitting in the body's `<noscript>` fallback text.
    private static func httpBannerString(from data: Data, info: HTTPBannerInfo?) -> String? {
        let raw = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1)
        guard let info else { return raw }

        var parts: [String] = []
        if let server = info.server { parts.append("Server: \(server)") }
        if let title = info.title { parts.append("Title: \(title)") }
        if let realm = info.authRealm { parts.append("Realm: \(realm)") }
        guard !parts.isEmpty else { return raw }

        let narrow = parts.joined(separator: " | ")
        let narrowGuess = guessFromBanner(narrow)
        if narrowGuess.manufacturer == nil, narrowGuess.os == nil, let raw {
            return narrow + " | " + raw
        }
        return narrow
    }

    /// Scans an explicit, possibly non-contiguous, set of ports on one host
    /// and calls `completion` once with everything found open (with banners
    /// where grabbable), refused or timed out. Meant for programmatic per-IP calls from
    /// DeviceEnrichmentCoordinator, one `PortScanner` instance per call.
    func scan(ip: String, ports: [Int], timeout: TimeInterval, completion: @escaping (PortScanResult) -> Void) {
        var results: [ScannedPort] = []
        var states = PortStates()
        var replyTime: TimeInterval?
        let resultsQueue = DispatchQueue(label: "PortScanner.results")
        let group = DispatchGroup()
        let queue = DispatchQueue.global(qos: .userInitiated)

        for port in ports {
            group.enter()
            let nwPort = NWEndpoint.Port(integerLiteral: NWEndpoint.Port.IntegerLiteralType(port))
            let certificate = CertificateBox()
            let parameters = PortScanner.connectionParameters(tls: tlsPorts.contains(port), ip: ip) { certificate.set($0, $1) }
            let isDirect = ScanRoute.shared.apply(to: parameters)
            let tcpTracker = ReadyTracker()
            let probe = ScanTrafficLedger.shared.record(ip: ip, port: port, isDirect: isDirect)
            let isTLS = tlsPorts.contains(port)
            let started = DispatchTime.now().uptimeNanoseconds
            func noteReply() {
                let elapsed = Double(DispatchTime.now().uptimeNanoseconds - started) / 1_000_000_000
                resultsQueue.sync {
                    replyTime = min(replyTime ?? elapsed, elapsed)
                    states.replyTimes[port] = elapsed
                }
            }
            if isTLS {
                TCPConnectMark.add(to: parameters) {
                    tcpTracker.markReady()
                    noteReply()
                }
            }
            let connection = NWConnection(host: NWEndpoint.Host(ip), port: nwPort, using: parameters)
            let flag = Flag()
            let readyTracker = ReadyTracker()
            let isHTTPShaped = httpPorts.contains(port) || tlsPorts.contains(port)
            let isConnectOnly = connectOnlyPorts.contains(port)
            let isRTSP = port == rtspPort
            let greeting = port == sshPort ? SSHGreeting() : nil
            let web = isHTTPShaped || isRTSP ? HTTPAnswer() : nil
            let spoken = Greeting()
            /// What an accepted connection gave before it ended.
            func partial(_ end: HTTPReplyReader.End) -> ScannedPort {
                greeting?.result(port: port, end: end) ?? web?.result(port: port, end: end, certificate: certificate.value, isRTSP: isRTSP)
                    ?? spoken.result(port: port, scanner: self, isTimedOut: end == .timedOut)
            }
            func finish(_ result: @autoclosure () -> ScannedPort) {
                guard flag.setCompleted() else { return }
                var result = result()
                result.tls = certificate.session
                resultsQueue.sync { results.append(result) }
                connection.cancel()
                group.leave()
            }
            func readWeb(_ web: HTTPAnswer) {
                connection.receive(minimumIncompleteLength: 1, maximumLength: HTTPReplyReader.maxBytes) { data, _, isComplete, error in
                    let (need, chunks) = web.add(data, isComplete: isComplete)
                    if need == .done || error != nil {
                        return finish(web.result(port: port, end: need == .done ? nil : .closedEarly, certificate: certificate.value, isRTSP: isRTSP))
                    }
                    if need == .moreOrQuiet {
                        queue.asyncAfter(deadline: .now() + HTTPReplyReader.quiet) {
                            if web.isSilent(since: chunks) { finish(web.result(port: port, end: .quiet, certificate: certificate.value, isRTSP: isRTSP)) }
                        }
                    }
                    readWeb(web)
                }
            }
            func readSpoken() {
                connection.receive(minimumIncompleteLength: 1, maximumLength: Greeting.maxBytes) { data, _, isComplete, error in
                    let (isFull, chunks) = spoken.add(data)
                    if isFull || isComplete || error != nil { return finish(spoken.result(port: port, scanner: self)) }
                    queue.asyncAfter(deadline: .now() + HTTPReplyReader.quiet) {
                        if spoken.isSilent(since: chunks) { finish(spoken.result(port: port, scanner: self)) }
                    }
                    readSpoken()
                }
            }
            func readGreeting(_ greeting: SSHGreeting) {
                connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, isComplete, error in
                    if greeting.add(data) || isComplete || error != nil { return finish(greeting.result(port: port, end: .closedEarly)) }
                    if greeting.shouldSendVersion() {
                        connection.send(content: SSHKexInit.clientVersionLine, completion: .contentProcessed { _ in })
                    }
                    readGreeting(greeting)
                }
            }

            connection.stateUpdateHandler = { state in
                ScanTrafficLedger.shared.setLocalPort(connection.localPort, of: probe)
                switch state {
                case .ready:
                    // Do NOT consume `flag` here. For the receive-only ports
                    // below (SSH/telnet/UniFi-inform), the remote side may
                    // never send anything unprompted. For the HTTP-shaped
                    // ports we do send a request, but a send failure or a
                    // response that simply never arrives means `receive`'s
                    // completion can still never fire. Either way,
                    // consuming the flag now would starve the timeout
                    // closure below of its only chance to ever resolve this
                    // port.
                    readyTracker.markReady()
                    // A TLS port is ready only after its handshake, so its time was taken when TCP connected.
                    if !isTLS { noteReply() }

                    if isConnectOnly {
                        // Presence only: nothing is written or read, so the open port is recorded and the connection closed.
                        finish(ScannedPort(port: port, banner: nil))
                    } else if let greeting {
                        // Reads the version line and the algorithm lists, both sent in the clear. No login is tried.
                        readGreeting(greeting)
                    } else if let web {
                        // HTTP servers wait for the client to speak first;
                        // unlike SSH/telnet below, nothing arrives here
                        // unprompted, so send a minimal GET before reading.
                        // The only bytes ever sent to an RTSP port are one OPTIONS request.
                        let request = isRTSP ? RTSPReply.optionsRequest(ip: ip, port: port) : Data("GET / HTTP/1.1\r\nHost: \(ip)\r\nConnection: close\r\n\r\n".utf8)
                        connection.send(content: request, completion: .contentProcessed { _ in
                            // Proceed to receive regardless of send outcome:
                            // a send error just means the read below will
                            // most likely time out with no data, which the
                            // timeout closure already handles via
                            // `readyTracker`.
                            readWeb(web)
                        })
                    } else {
                        readSpoken()
                    }
                case .failed(let error), .waiting(let error):
                    // NWConnection reports a LAN connection-refused as `.waiting(error)`, not `.failed`, so both end the port at once
                    // rather than burning the full timeout.
                    let isRefused = error == .posix(.ECONNREFUSED)
                    if isRefused { noteReply() }
                    // A connection lost after it opened keeps the port and what it said.
                    if readyTracker.wasReady() { return finish(partial(.closedEarly)) }
                    // The handshake failed after TCP connected, so the port is open.
                    if tcpTracker.wasReady() {
                        return finish(ScannedPort(port: port, banner: nil, certificate: certificate.value, tlsError: PortScanner.tlsText(error)))
                    }
                    guard flag.setCompleted() else { return }
                    resultsQueue.sync { if isRefused { states.refused.append(port) } else { states.failed[port] = PortStates.text(error) } }
                    connection.cancel()
                    group.leave()
                default: break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                // The port accepted a connection but never spoke, or not to the end: it is still open, as a web UI on 443 without a banner.
                if readyTracker.wasReady() { return finish(partial(.timedOut)) }
                if tcpTracker.wasReady() {
                    let seen = certificate.value
                    return finish(ScannedPort(port: port, banner: nil, certificate: seen, tlsError: seen == nil ? PortScanner.silentTLS : "Ended at the timeout"))
                }
                guard flag.setCompleted() else { return }
                resultsQueue.sync { states.timedOut.append(port) }
                connection.cancel()
                group.leave()
            }
        }

        group.notify(queue: .main) {
            resultsQueue.sync {
                states.refused.sort()
                states.timedOut.sort()
                completion(PortScanResult(open: results, states: states, replyTime: replyTime))
            }
        }
    }
}
