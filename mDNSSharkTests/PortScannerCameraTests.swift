// mDNSSharkTests/PortScannerCameraTests.swift
import Testing
import Foundation
import Network
import Security
import DeviceFingerprint
@testable import mDNSShark

/// Accepts connections on an ephemeral loopback port, optionally speaks first or replies to the first bytes, and records every byte and the close.
private final class LoopbackListener: @unchecked Sendable {
    private let listener: NWListener
    private let greeting: Data?
    private let reply: Data?
    /// Sent 200 ms after the greeting or the reply.
    private let later: Data?
    /// Drops the connection at the first bytes, as a server does that refuses a handshake.
    private let hangsUp: Bool
    private let lock = NSLock()
    private var captured = Data()
    private var closed = false
    private var replied = Set<ObjectIdentifier>()
    private var connections: [NWConnection] = []

    init?(greeting: Data? = nil, reply: Data? = nil, later: Data? = nil, hangsUp: Bool = false, parameters: NWParameters = .tcp) {
        guard let l = try? NWListener(using: parameters, on: .any) else { return nil }
        listener = l
        self.greeting = greeting
        self.reply = reply
        self.later = later
        self.hangsUp = hangsUp
        l.newConnectionHandler = { [weak self] connection in
            guard let self else { return }
            self.lock.lock(); self.connections.append(connection); self.lock.unlock()
            connection.start(queue: .global())
            if let greeting = self.greeting { self.send(greeting, on: connection) }
            self.drain(connection)
        }
    }

    /// Starts listening and returns the port the system chose, or nil if the listener failed.
    func start() async -> Int? {
        await withCheckedContinuation { (c: CheckedContinuation<Int?, Never>) in
            let once = NSLock()
            var done = false
            listener.stateUpdateHandler = { [listener] state in
                var result: Int??
                switch state {
                case .ready: result = .some(listener.port.map { Int($0.rawValue) })
                case .failed, .cancelled: result = .some(nil)
                default: break
                }
                guard let value = result else { return }
                once.lock(); defer { once.unlock() }
                if !done { done = true; c.resume(returning: value) }
            }
            listener.start(queue: .global())
        }
    }

    private func drain(_ connection: NWConnection) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            self.lock.lock()
            if let data { self.captured.append(data) }
            if isComplete || error != nil { self.closed = true }
            let sendReply = !(data ?? Data()).isEmpty && !self.replied.contains(ObjectIdentifier(connection)) && self.reply != nil
            if sendReply { self.replied.insert(ObjectIdentifier(connection)) }
            self.lock.unlock()
            if self.hangsUp, data != nil { return connection.cancel() }
            if sendReply, let reply = self.reply { self.send(reply, on: connection) }
            if error == nil, !isComplete { self.drain(connection) }
        }
    }

    private func send(_ data: Data, on connection: NWConnection) {
        connection.send(content: data, completion: .contentProcessed { _ in })
        guard let later else { return }
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { connection.send(content: later, completion: .contentProcessed { _ in }) }
    }

    var bytes: Data { lock.lock(); defer { lock.unlock() }; return captured }
    var sawClose: Bool { lock.lock(); defer { lock.unlock() }; return closed }
    func stop() { listener.cancel(); lock.lock(); connections.forEach { $0.cancel() }; lock.unlock() }
}

@Suite("PortScanner camera ports")
struct PortScannerCameraTests {

    private func scan(_ scanner: PortScanner, _ ports: [Int], timeout: TimeInterval = 1.5) async -> [ScannedPort] {
        await withCheckedContinuation { c in
            scanner.scan(ip: "127.0.0.1", ports: ports, timeout: timeout) { c.resume(returning: $0.open) }
        }
    }

    @Test("554 and 8000 are always scanned, the connect-only ports only with a camera hint")
    func portListsFollowTheHint() {
        let off = PortScanner.ports(cameraHint: false)
        let on = PortScanner.ports(cameraHint: true)
        #expect(off == PortScanner.uniFiRelevantPorts + [554, 8000, 21, 139, 445, 3389, 5800, 5900, 62078])
        #expect(Set(off).count == off.count && Set(PortScanner.silentServicePorts).isSubset(of: off))
        for port in [8554, 37777, 34567, 2020, 9000, 1935, 7441] {
            #expect(!off.contains(port))
            #expect(on.contains(port))
        }
        #expect(Set(on).isSuperset(of: off))
    }

    @Test("a connect-only port is reported open, closed right after connect, and receives zero bytes")
    func connectOnlyWritesNothing() async throws {
        let listener = try #require(LoopbackListener())
        let port = try #require(await listener.start())
        defer { listener.stop() }
        let timeout: TimeInterval = 10
        let started = Date()
        let result = await scan(PortScanner(connectOnlyPorts: [port]), [port], timeout: timeout)
        let elapsed = Date().timeIntervalSince(started)
        try await Task.sleep(nanoseconds: 300_000_000)
        #expect(elapsed < timeout / 2, "the scanner waited for a banner instead of closing")
        #expect(result.map(\.port) == [port])
        #expect(result.first?.banner == nil)
        #expect(listener.bytes.isEmpty)
        #expect(listener.sawClose)
    }

    @Test("port 8000 is read only: the Hikvision banner is labelled and nothing is written")
    func port8000ReadOnly() async throws {
        let banner = Data([0, 0, 0, 0x10, 0, 0, 0, 0x1e, 0, 0, 0, 0x1e, 0, 0, 0, 0])
        let listener = try #require(LoopbackListener(greeting: banner))
        let port = try #require(await listener.start())
        defer { listener.stop() }
        let result = await scan(PortScanner(hikvisionControlPort: port), [port])
        try await Task.sleep(nanoseconds: 300_000_000)
        #expect(result.first?.banner == "Hikvision camera control port (binary banner)")
        #expect(listener.bytes.isEmpty)
    }

    @Test("the RTSP port gets exactly one OPTIONS request and its reply becomes the literal banner text")
    func rtspSendsOneOptions() async throws {
        let raw = "RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nServer: Dahua Rtsp Server\r\nWWW-Authenticate: Digest realm=\"Login to 4K0123\", nonce=\"abc\"\r\n\r\n"
        let listener = try #require(LoopbackListener(reply: Data(raw.utf8)))
        let port = try #require(await listener.start())
        defer { listener.stop() }
        let result = await scan(PortScanner(rtspPort: port), [port])
        try await Task.sleep(nanoseconds: 300_000_000)
        #expect(listener.bytes == RTSPReply.optionsRequest(ip: "127.0.0.1", port: port))
        let expected = try #require(RTSPReply.parse(Data(raw.utf8))).bannerText
        #expect(result.map(\.port) == [port])
        #expect(result.first?.banner == expected)
        #expect(expected.hasPrefix("RTSP/1.0 401 Unauthorized | Server: Dahua Rtsp Server"))
    }

    @Test("an HTTP answer keeps its status, Server, title and realm")
    func httpProbeKeepsParsedFields() async throws {
        let raw = "HTTP/1.1 401 Unauthorized\r\nServer: lighttpd/1.4.59\r\nWWW-Authenticate: Basic realm=\"Camera\"\r\n\r\n<title>Login</title>"
        let listener = try #require(LoopbackListener(reply: Data(raw.utf8)))
        let port = try #require(await listener.start())
        defer { listener.stop() }
        let result = await scan(PortScanner(httpPorts: [port]), [port])
        let info = try #require(result.first?.httpInfo)
        #expect(info.server == "lighttpd/1.4.59" && info.title == "Login" && info.authRealm == "Camera" && info.statusCode == 401)
        #expect(info.headers.map(\.name) == ["Server", "WWW-Authenticate"])
        #expect(result.first?.certificate == nil)
    }

    /// Scans one web server that answers with `reply`, then with `later`, and never closes.
    private func web(_ reply: String, later: String? = nil, timeout: TimeInterval = 4) async throws -> (port: ScannedPort, seconds: TimeInterval) {
        let listener = try #require(LoopbackListener(reply: Data(reply.utf8), later: later.map { Data($0.utf8) }))
        let port = try #require(await listener.start())
        defer { listener.stop() }
        let started = Date()
        let found = await scan(PortScanner(httpPorts: [port]), [port], timeout: timeout)
        return (try #require(found.first), Date().timeIntervalSince(started))
    }

    @Test("a page that comes after its headers is read, and the silence that ended it is named")
    func latePage() async throws {
        let (port, _) = try await web("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", later: "<title>Acme NVR</title>")
        #expect(port.httpInfo?.title == "Acme NVR" && port.incomplete == "Ended after 0.5 s of silence")
        let facts = await DeviceEnrichmentCoordinator.facts(ports: [port]).facts
        #expect(facts.map(\.label) == ["Status", "Title", "Content-Type", "Incomplete"])
    }

    @Test("a page that stalls keeps what came and says so")
    func stalledPage() async throws {
        let (port, _) = try await web("HTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\n<title>Acme</title>", timeout: 1.5)
        #expect(port.httpInfo?.title == "Acme" && port.incomplete == "Ended at the timeout, 19 of 900 bytes")
    }

    @Test("an answer that is complete ends the read at once")
    func headerOnlyAnswer() async throws {
        let (port, seconds) = try await web("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
        #expect(port.httpInfo?.statusCode == 401 && port.incomplete == nil && seconds < 1)
    }

    @Test("a maker's name deep in a page is shown but does not name the maker")
    func deepNameIsNoGuess() async throws {
        let (port, _) = try await web("HTTP/1.1 200 OK\r\nContent-Length: 9004\r\n\r\n" + String(repeating: "x", count: 9_000) + "asus")
        let answer = await DeviceEnrichmentCoordinator.enrichment(ports: [port])
        #expect(answer.manufacturer == nil && port.httpInfo?.page.first?.value.hasSuffix("asus") == true)
    }

    @Test("a port that speaks first keeps its literal banner, and an RTSP port its parsed reply")
    func rawBannerAndRTSPReplyAreKept() async throws {
        let ssh = try #require(LoopbackListener(greeting: Data("SSH-2.0-dropbear\r\n".utf8)))
        let sshPort = try #require(await ssh.start())
        defer { ssh.stop() }
        #expect(await scan(PortScanner(), [sshPort]).first?.rawBanner == "SSH-2.0-dropbear\r\n")
        let rtsp = try #require(LoopbackListener(reply: Data("RTSP/1.0 200 OK\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n".utf8)))
        let rtspPort = try #require(await rtsp.start())
        defer { rtsp.stop() }
        #expect(await scan(PortScanner(rtspPort: rtspPort), [rtspPort]).first?.rtsp?.publicMethods == "OPTIONS, DESCRIBE")
    }

    @Test("a greeting sent in pieces is one banner, and bytes that are not text are shown as hex")
    func wholeGreeting() async throws {
        let ftp = try #require(LoopbackListener(greeting: Data("220-Acme\r\n".utf8), later: Data("220 v2\r\n".utf8)))
        let port = try #require(await ftp.start())
        defer { ftp.stop() }
        let found = await scan(PortScanner(), [port], timeout: 4)
        #expect(found.first?.rawBanner == "220-Acme\r\n220 v2\r\n" && found.first?.bannerHex == nil && found.first?.incomplete == nil)
        let telnet = try #require(LoopbackListener(greeting: Data([0xFF, 0xFD, 0x01, 0xFF, 0xFD, 0x1F])))
        let telnetPort = try #require(await telnet.start())
        defer { telnet.stop() }
        let answer = await scan(PortScanner(), [telnetPort], timeout: 4)
        #expect(answer.first?.bannerHex == "ff fd 01 ff fd 1f" && answer.first?.rawBanner == nil)
        #expect(await DeviceEnrichmentCoordinator.facts(ports: answer).facts.map(\.label) == ["Banner (hex)"])
        let long = try #require(LoopbackListener(greeting: Data(repeating: 0x61, count: 6_000)))
        let longPort = try #require(await long.start())
        defer { long.stop() }
        #expect(await scan(PortScanner(), [longPort], timeout: 4).first?.incomplete == "Cut at 4 KB")
    }

    @Test("a port that accepts the connection and drops the TLS handshake is open, with the error")
    func failedHandshakeIsAnOpenPort() async throws {
        let listener = try #require(LoopbackListener(hangsUp: true))
        let port = try #require(await listener.start())
        defer { listener.stop() }
        let found = await scan(PortScanner(tlsPorts: [port]), [port])
        #expect(found.first?.port == port && found.first?.tlsError != nil)
        #expect(await DeviceEnrichmentCoordinator.facts(ports: found).facts.map(\.label) == ["TLS error"])
    }

    @Test("a TLS port that accepts the connection and stays silent is open, with the time TCP took")
    func silentTLSPortIsOpen() async throws {
        let listener = try #require(LoopbackListener())
        let port = try #require(await listener.start())
        defer { listener.stop() }
        let closed = try #require(LoopbackListener())
        let closedPort = try #require(await closed.start())
        closed.stop()
        try await Task.sleep(for: .milliseconds(200))
        let result = await withCheckedContinuation { c in
            PortScanner(tlsPorts: [port, closedPort]).scan(ip: "127.0.0.1", ports: [port, closedPort], timeout: 1.5) { c.resume(returning: $0) }
        }
        #expect(result.open.map(\.port) == [port] && result.open.first?.tlsError == "No answer")
        #expect(result.states.refused == [closedPort] && result.states.timedOut.isEmpty)
        let time = try #require(result.states.replyTimes[port])
        #expect(time < 1)
    }

    @Test("an RTSP reply in pieces is read to the end of its headers and body, and one that stops says so")
    func wholeRTSPReply() async throws {
        let start = "RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Acme\r\n"
        let whole = try #require(LoopbackListener(reply: Data(start.utf8), later: Data("X-Model: AC-1\r\nContent-Length: 5\r\n\r\nhello".utf8)))
        let port = try #require(await whole.start())
        defer { whole.stop() }
        let found = await scan(PortScanner(rtspPort: port), [port], timeout: 4)
        #expect(found.first?.rtsp?.body == "hello" && found.first?.incomplete == nil)
        let facts = await DeviceEnrichmentCoordinator.facts(ports: found).facts
        #expect(facts.map { "\($0.label): \($0.value)" } == ["Status: RTSP/1.0 200 OK", "Server: Acme", "CSeq: 1", "X-Model: AC-1", "Content-Length: 5", "Body: hello"])
        #expect(facts.map(\.isMain) == [true, true, false, false, false, false])
        let stalled = try #require(LoopbackListener(reply: Data(start.utf8)))
        let stalledPort = try #require(await stalled.start())
        defer { stalled.stop() }
        let part = await scan(PortScanner(rtspPort: stalledPort), [stalledPort])
        #expect(part.first?.rtsp?.server == "Acme" && part.first?.incomplete == "Ended at the timeout")
    }

    @Test("a failed port names its reason")
    func failureTexts() {
        #expect([NWError.posix(.ECONNRESET), .posix(.EHOSTUNREACH), .posix(.EHOSTDOWN), .posix(.EPERM)].map(PortStates.text)
            == ["Connection reset", "Host unreachable", "Host down", "Error 1"])
        #expect(PortScanner.tlsText(.tls(-9806)).hasPrefix("-9806"))
    }

    /// A KEXINIT message with these lists, as a server sends it.
    private func kexInit(_ lists: [String]) -> Data {
        func number(_ n: Int) -> [UInt8] { [0, 0, UInt8(n >> 8), UInt8(n & 255)] }
        let body: [UInt8] = [20] + [UInt8](repeating: 1, count: 16) + lists.flatMap { number($0.utf8.count) + Array($0.utf8) } + [0, 0, 0, 0, 0]
        return Data(number(body.count + 5) + [4] + body + [0, 0, 0, 0])
    }

    @Test("an SSH server that waits for the client's version line gets one line, and its algorithm lists are kept")
    func sshAlgorithms() async throws {
        let lists = ["curve25519-sha256", "ssh-ed25519,ssh-rsa", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]
        let waits = try #require(LoopbackListener(greeting: Data("SSH-2.0-OpenSSH_9.6\r\n".utf8), reply: kexInit(lists)))
        let port = try #require(await waits.start())
        defer { waits.stop() }
        let found = await scan(PortScanner(sshPort: port), [port], timeout: 10)
        #expect(found.first?.rawBanner == "SSH-2.0-OpenSSH_9.6" && found.first?.ssh?.hostKeys == ["ssh-ed25519", "ssh-rsa"])
        #expect(waits.bytes == SSHKexInit.clientVersionLine)
        let facts = await DeviceEnrichmentCoordinator.facts(ports: found).facts
        #expect(facts.map(\.label) == ["Banner", "Key exchange", "Host keys", "Ciphers", "MACs", "Compression", "Legacy algorithms"])
        #expect(facts.last?.value == "ssh-rsa")

        let other = ["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha2-512", "none", "zlib@openssh.com", "en", ""]
        let reply = Data("Staff only\r\nSSH-2.0-x\r\n".utf8) + kexInit(other)
        let port22 = ScannedPort(port: 22, banner: nil, ssh: SSHKexInit.parse(reply), preamble: SSHKexInit.preamble(in: reply))
        let lines = await DeviceEnrichmentCoordinator.facts(ports: [port22]).facts.map { "\($0.label): \($0.value)" }
        #expect(lines == [
            "Text before version: Staff only", "Key exchange: curve25519-sha256", "Host keys: ssh-ed25519", "Ciphers: aes128-ctr", "Ciphers to client: aes256-ctr",
            "MACs: hmac-sha2-256", "MACs to client: hmac-sha2-512", "Compression: none", "Compression to client: zlib@openssh.com", "Languages: en"
        ])

        let silent = try #require(LoopbackListener(greeting: Data("SSH-2.0-dropbear\r\n".utf8)))
        let silentPort = try #require(await silent.start())
        defer { silent.stop() }
        let partial = await scan(PortScanner(sshPort: silentPort), [silentPort])
        #expect(partial.first?.rawBanner == "SSH-2.0-dropbear" && partial.first?.ssh == nil && partial.first?.incomplete == "Ended at the timeout")
    }

    @Test("binary data after a greeting line leaves the line")
    func displayBannerKeepsTheGreeting() {
        #expect(PortScanner.displayBanner(Data("SSH-2.0-x\r\n".utf8) + Data([0x00, 0xFF, 0xFE])) == "SSH-2.0-x")
        #expect(PortScanner.displayBanner(Data([0xFF, 0xFD, 0x01])) == nil)
        #expect(PortScanner.displayBanner(nil) == nil)
    }

    /// A server with the made-up certificate and its issuer. `asksBack` makes it want a certificate from the client, which has none.
    private func tlsServer(asksBack: Bool = false) throws -> LoopbackListener {
        let options = NWProtocolTLS.Options(), security = options.securityProtocolOptions
        sec_protocol_options_set_local_identity(security, try #require(CertificateFixture.serverIdentity()))
        if asksBack {
            sec_protocol_options_set_max_tls_protocol_version(security, .TLSv12)
            sec_protocol_options_set_peer_authentication_required(security, true)
        }
        return try #require(LoopbackListener(reply: Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8), parameters: NWParameters(tls: options)))
    }

    @Test("every scan of a TLS port shows its chain, version and cipher, also when the last one was a moment ago")
    func everyScanSeesTheCertificate() async throws {
        let listener = try tlsServer()
        let port = try #require(await listener.start())
        defer { listener.stop() }
        for _ in 1...3 {
            let found = try #require(await scan(PortScanner(tlsPorts: [port]), [port], timeout: 10).first)
            #expect(found.httpInfo?.statusCode == 200 && found.tls?.version == "TLS 1.3" && found.tls?.cipher?.hasPrefix("TLS_") == true && found.tls?.alpn == nil)
            let certificate = try #require(found.certificate)
            #expect(certificate.subjectCN == "nvr.example" && certificate.publicKey == "RSA 2048" && certificate.chain.map(\.subjectCN) == ["Acme Device CA"])
            let facts = await DeviceEnrichmentCoordinator.facts(ports: [found]).facts
            #expect(facts.filter { ["TLS version", "Cipher"].contains($0.appLabel) }.map(\.value) == [found.tls?.version, found.tls?.cipher])
        }
    }

    @Test("a handshake that fails after the certificate keeps the certificate and the version")
    func aLateHandshakeFailureKeepsWhatWasSeen() async throws {
        let listener = try tlsServer(asksBack: true)
        let port = try #require(await listener.start())
        defer { listener.stop() }
        let found = try #require(await scan(PortScanner(tlsPorts: [port]), [port], timeout: 10).first)
        #expect(found.tlsError != nil && found.certificate?.subjectCN == "nvr.example" && found.tls?.version == "TLS 1.2" && found.tls?.cipher != nil)
    }

    #if targetEnvironment(simulator)
    @Test("a TLS port keeps the device's certificate, and a self-signed one is read but not verified")
    func tlsProbeKeepsTheCertificate() async throws {
        let domain = "scan-cert.test"
        defer { KeychainStore.deleteLeafItems(domain: domain) }
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]
        let key = try #require(SecKeyCreateRandomKey(attrs as CFDictionary, nil))
        let der = try X509CertBuilder.buildSelfSignedCA(cn: "192.168.1.20", privateKey: key)
        try KeychainStore.saveLeafKey(key, domain: domain)
        try KeychainStore.saveLeafCert(try #require(SecCertificateCreateWithData(nil, der as CFData)), domain: domain)
        let identity = try #require(KeychainStore.loadLeafIdentity(domain: domain).flatMap(sec_identity_create))
        let options = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(options.securityProtocolOptions, identity)
        let listener = try #require(LoopbackListener(reply: Data("HTTP/1.1 200 OK\r\n\r\n".utf8), parameters: NWParameters(tls: options)))
        let port = try #require(await listener.start())
        defer { listener.stop() }
        let result = await scan(PortScanner(tlsPorts: [port]), [port], timeout: 10)
        #expect(result.first?.httpInfo?.statusCode == 200)
        #expect(result.first?.certificate == X509Summary.make(der: der, verifiedBySystem: false))
    }
    #endif

    @Test("port 8000 labelling: non-matching, truncated and the 0d variant stay literal or empty")
    func port8000Matching() {
        #expect(PortScanner().listenBanner(port: 8000, data: Data("SSH-2.0-x".utf8)) == "SSH-2.0-x")
        #expect(PortScanner().listenBanner(port: 8000, data: Data([0, 0, 0, 0x10, 0, 0, 0, 0x1e])) != CameraPortBanner.hikvisionControlLabel)
        #expect(PortScanner().listenBanner(port: 8000, data: Data()) == nil)
        #expect(PortScanner().listenBanner(port: 22, data: Data([0, 0, 0, 0x10, 0, 0, 0, 0x1e, 0, 0, 0, 0x1e, 0, 0, 0, 0])) != CameraPortBanner.hikvisionControlLabel)
        #expect(PortScanner().listenBanner(port: 8000, data: Data([0, 0, 0, 0x10, 0, 0, 0, 0x0d, 0, 0, 0, 0x0d, 0, 0, 0, 0])) != CameraPortBanner.hikvisionControlLabel)
    }

    @Test("an RTSP reply becomes literal banner text that feeds the manufacturer guess")
    func rtspBannerText() {
        let reply = Data("RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nServer: Dahua Rtsp Server\r\n\r\n".utf8)
        let banner = PortScanner.rtspBanner(from: reply)
        #expect(banner == "RTSP/1.0 401 Unauthorized | Server: Dahua Rtsp Server")
        #expect(guessFromBanner(banner ?? "").manufacturer == "Dahua")
        #expect(PortScanner.rtspBanner(from: nil) == nil)
    }
}

@MainActor
@Suite("Camera hint for the connect-only ports")
struct CameraHintViewModelTests {
    private func viewModel() -> NetworkScanViewModel {
        NetworkScanViewModel(ownAddresses: { [] }, probe: { _, _ in })
    }

    private func row(type: String, name: String, ip: String) -> NetworkScanner.Device {
        let row = NetworkScanner.Device(serviceName: name, serviceDomain: "local.", serviceType: type)
        row.resolvedIPAddress = ip
        row.hostName = "\(name).local."
        row.port = 80
        row.resolveSettled = true
        return row
    }

    @Test("an _rtsp._tcp row sets the hint for its address, and a new scan clears it")
    func rtspRowSetsHint() {
        let vm = viewModel()
        _ = vm.merge(raw: [row(type: "_rtsp._tcp", name: "cam", ip: "203.0.113.20")])
        #expect(vm.cameraHint(forProbeIP: "203.0.113.20", arpMAC: nil))
        #expect(!vm.cameraHint(forProbeIP: "203.0.113.21", arpMAC: nil))
        vm.resetForNewScan()
        #expect(!vm.cameraHint(forProbeIP: "203.0.113.20", arpMAC: nil))
    }

    @Test("a Hikvision OUI MAC is a hint and an Apple MAC is not")
    func macVendorHint() {
        let vm = viewModel()
        #expect(vm.cameraHint(forProbeIP: "203.0.113.30", arpMAC: "00:bc:99:11:22:33"))
        #expect(!vm.cameraHint(forProbeIP: "203.0.113.30", arpMAC: "00:03:93:11:22:33"))
        #expect(!vm.cameraHint(forProbeIP: "203.0.113.30", arpMAC: nil))
    }

    @Test("a merged row whose device type is camera is a hint")
    func mergedCameraRowHint() {
        let vm = viewModel()
        vm.devices = [DiscoveredDevice(hostname: "cam", ipAddress: "203.0.113.40",
                                       bonjourServices: [BonjourService(serviceType: "_axis-video._tcp", serviceName: "AXIS", port: 554)])]
        #expect(vm.devices[0].deviceType == .camera)
        #expect(vm.cameraHint(forProbeIP: "203.0.113.40", arpMAC: nil))
    }

    @Test("an AirPlay TV and a plain host are not hints")
    func nonCameraHosts() {
        let vm = viewModel()
        vm.devices = vm.merge(raw: [row(type: "_airplay._tcp", name: "tv", ip: "203.0.113.50"),
                                    row(type: "_http._tcp", name: "plain", ip: "203.0.113.51")])
        #expect(!vm.cameraHint(forProbeIP: "203.0.113.50", arpMAC: nil))
        #expect(!vm.cameraHint(forProbeIP: "203.0.113.51", arpMAC: nil))
    }

    @Test func onlyARefusalIsReportedAsRefused() async {
        // Nothing listens on port 1 of this Mac, so it refuses; 192.0.2.1 is a documentation address that never answers.
        func outcome(_ ip: String) async -> [[Int]] {
            await withCheckedContinuation { c in
                PortScanner().scan(ip: ip, ports: [1], timeout: 1) { c.resume(returning: [$0.open.map(\.port), $0.states.refused, $0.states.timedOut]) }
            }
        }
        #expect(await outcome("127.0.0.1") == [[], [1], []])
        #expect(await outcome("192.0.2.1") == [[], [], [1]])
    }
}
