// PacketTunnel/TLSInterceptor.swift
import Foundation
import Security
import Network
import NetworkExtension
import HTTPExchange
import os

// MARK: - SNI Parser

func parseSNI(from buffer: Data) -> String? {
    let bytes = [UInt8](buffer)
    guard bytes.count > 5, bytes[0] == 0x16 else { return nil }
    // Deliberately not requiring bytes.count >= 5 + recLen (the full
    // declared TLS record length) here: a modern TLS 1.3 ClientHello with a
    // post-quantum hybrid key-share extension routinely exceeds one TCP
    // segment (e.g. a real 1554-byte ClientHello arriving as 1460 + 94
    // bytes), and the SNI extension sits well before the end of the
    // record; requiring the whole thing up front discarded a real,
    // already-buffered SNI on every such ClientHello, silently falling
    // back to dstIP. Every later field access below already has its own
    // bounds check (`guard i + ... <= bytes.count`), so parsing just stops
    // and returns nil if we genuinely don't have enough bytes yet to reach
    // the SNI extension, so there is no need for this to be checked twice, and this
    // copy of the check was actively wrong for the truncated-buffer case.
    guard bytes[5] == 0x01 else { return nil }
    var i = 5 + 4
    guard i + 34 < bytes.count else { return nil }
    i += 2 + 32
    let sessionLen = Int(bytes[i]); i += 1 + sessionLen
    guard i + 2 <= bytes.count else { return nil }
    let cipherLen = Int(bytes[i]) << 8 | Int(bytes[i+1]); i += 2 + cipherLen
    guard i + 1 <= bytes.count else { return nil }
    let compLen = Int(bytes[i]); i += 1 + compLen
    guard i + 2 <= bytes.count else { return nil }
    let extTotal = Int(bytes[i]) << 8 | Int(bytes[i+1]); i += 2
    let extEnd = i + extTotal
    while i + 4 <= extEnd && i + 4 <= bytes.count {
        let extType = Int(bytes[i]) << 8 | Int(bytes[i+1])
        let extLen  = Int(bytes[i+2]) << 8 | Int(bytes[i+3])
        i += 4
        if extType == 0x0000 {
            guard i + 5 <= bytes.count else { return nil }
            let nameLen = Int(bytes[i+3]) << 8 | Int(bytes[i+4])
            guard i + 5 + nameLen <= bytes.count else { return nil }
            return String(bytes: Array(bytes[(i+5)..<(i+5+nameLen)]), encoding: .utf8)
        }
        i += extLen
    }
    return nil
}

// MARK: - LeafCertCache

final class LeafCertCache {
    private static let maxSize = 200
    private var cache: [String: SecIdentity] = [:]
    private var insertionOrder: [String] = []
    // Guards only `cache`/`insertionOrder`, held just long enough to read or
    // write a dictionary entry, never across makeIdentity().
    private let cacheLock = NSLock()
    // One lock per domain, created on first use and never removed (even
    // once that domain is evicted from `cache`), so first-time cert minting
    // for one domain (CA lookup, DER subject parse, key generation, and the
    // dummy ECDSA test signature in verifyUsable, all inside makeIdentity)
    // never blocks a concurrent first-time mint for a different domain. A
    // single shared lock around the whole identity(for:) body previously
    // serialized every domain's mint against every other's: a page pulling
    // from several third-party domains at once queued each one's cert-mint
    // behind every other concurrent one instead of running independently.
    // Same domain still serializes against itself, which is required (two
    // concurrent first-time lookups for one domain must not double-mint/
    // double-write its keychain items) and also against the domain's own
    // eviction cleanup below. Never removing a domain's lock on eviction is
    // deliberate: an evicted domain's NSLock instance must stay the one and
    // only lock anyone (a re-mint, or the eviction that just happened) ever
    // acquires for that domain string, or eviction cleanup and a re-mint of
    // the same just-evicted domain could hold two different locks and run
    // concurrently, doubly-writing (or deleting out from under) the same
    // keychain tag. The set of distinct domains ever seen is small and
    // bounded relative to a device's lifetime; purge() clears this too.
    private var domainLocks: [String: NSLock] = [:]
    private let domainLocksLock = NSLock()

    private func lock(forDomain domain: String) -> NSLock {
        domainLocksLock.lock(); defer { domainLocksLock.unlock() }
        if let existing = domainLocks[domain] { return existing }
        let new = NSLock()
        domainLocks[domain] = new
        return new
    }

    func identity(for domain: String) throws -> SecIdentity {
        cacheLock.lock()
        if let id = cache[domain] { cacheLock.unlock(); return id }
        cacheLock.unlock()

        let domainLock = lock(forDomain: domain)
        domainLock.lock(); defer { domainLock.unlock() }

        // Re-check: another thread may have minted this domain's identity
        // between the unlocked check above and acquiring domainLock.
        cacheLock.lock()
        if let id = cache[domain] { cacheLock.unlock(); return id }
        cacheLock.unlock()

        let id = try makeIdentity(domain: domain)

        cacheLock.lock()
        cache[domain] = id
        insertionOrder.append(domain)
        var evicted: String?
        if insertionOrder.count > Self.maxSize {
            evicted = insertionOrder.removeFirst()
            if let evicted { cache.removeValue(forKey: evicted) }
        }
        cacheLock.unlock()
        // Deleting the evicted domain's keychain items here, under our own
        // domainLock, would be the wrong lock: a concurrent identity(for:)
        // for that same evicted domain acquires ITS OWN domain lock, not
        // ours, so the two could interleave (its fresh SecItemAdd racing
        // this SecItemDelete, or this delete running after it re-inserted
        // into `cache`, wiping out keychain items `cache` still points at).
        // Acquiring the evicted domain's own lock (the same NSLock instance
        // any re-mint of it also acquires, since domain locks are never
        // removed) and re-checking `cache` under it closes that race: if a
        // re-mint won the lock first and is now cached again, its keychain
        // items must survive, so the delete is skipped.
        if let evicted {
            let evictedLock = lock(forDomain: evicted)
            evictedLock.lock()
            cacheLock.lock()
            let stillEvicted = cache[evicted] == nil
            cacheLock.unlock()
            if stillEvicted {
                KeychainStore.deleteAllLeafItems(domains: [evicted])
            }
            evictedLock.unlock()
        }
        return id
    }

    private func makeIdentity(domain: String) throws -> SecIdentity {
        guard let caKey = KeychainStore.loadCAKey() else {
            throw TLSInterceptorError.caKeyMissing
        }
        // The leaf's issuer must be the CA certificate's subject, byte for
        // byte: the device builds the chain from the leaf to the installed
        // CA by that name.
        guard let caCert = KeychainStore.loadCACert(),
              let issuer = X509CertBuilder.subjectName(fromCertificateDER: SecCertificateCopyData(caCert) as Data)
        else {
            throw TLSInterceptorError.caCertMissing
        }
        let tag = Data("mdns.leaf.\(domain)".utf8)
        SecItemDelete([
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrAccessGroup as String: KeychainStore.accessGroup
        ] as CFDictionary)
        // kSecAttrIsPermanent/ApplicationTag/AccessGroup are scoped under
        // kSecPrivateKeyAttrs deliberately, not left at the top level: for
        // SecKeyCreateRandomKey generating an EC key PAIR, top-level
        // attributes apply to BOTH halves unless overridden per-half, which
        // persists the public key to keychain too, under the exact same
        // application tag as the private key. Two keychain items (one
        // public, one private) sharing one tag is exactly the ambiguity
        // that let identity lookup return the public half as if it were the
        // signing key. Confirmed on-device via LeafCertCache.verifyUsable:
        // SecIdentityCopyPrivateKey reported kSecAttrKeyClass=0 (public;
        // Security framework represents kSecAttrKeyClassPublic as the
        // literal string "0" and Private as "1") and canSign=0, exactly
        // matching a public key handed back in place of the private one.
        // The public key here only ever needs to exist in memory long
        // enough to embed in the leaf's SPKI below; it never needs its own
        // keychain item.
        let keyAttrs: [String: Any] = [
            kSecAttrKeyType as String:       kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String:    true,
                kSecAttrAccessGroup as String:    KeychainStore.accessGroup,
                // Without this the key cannot be created or read while the phone is locked, and new hosts are dropped.
                kSecAttrAccessible as String: KeychainStore.accessClass,
                kSecAttrApplicationTag as String: tag
            ]
        ]
        var cfErr: Unmanaged<CFError>?
        guard let leafPrivKey = SecKeyCreateRandomKey(keyAttrs as CFDictionary, &cfErr) else {
            throw cfErr!.takeRetainedValue() as Error
        }
        guard let leafPubKey = SecKeyCopyPublicKey(leafPrivKey) else {
            throw TLSInterceptorError.cannotExtractPublicKey
        }
        let certDER = try X509CertBuilder.buildLeafCert(
            domain: domain, leafPublicKey: leafPubKey, caPrivateKey: caKey, issuer: issuer
        )
        guard let cert = SecCertificateCreateWithData(nil, certDER as CFData) else {
            throw TLSInterceptorError.certCreationFailed
        }
        try KeychainStore.saveLeafCert(cert, domain: domain)
        guard let id = KeychainStore.loadLeafIdentity(domain: domain) else {
            throw TLSInterceptorError.identityLookupFailed
        }
        try Self.verifyUsable(id, expectedLeafDER: certDER, domain: domain)
        return id
    }

    /// The device-facing TLS server's first flight (ServerHello …
    /// CertificateVerify … Finished) is produced as one unit, and
    /// CertificateVerify needs an ECDSA-SHA256 signature from this identity's
    /// private key. If that signature can't be produced, Network.framework
    /// aborts while processing the ClientHello: the accepted connection's
    /// receive completes with `-9858: handshake failed` while its state is
    /// still `.preparing`, and not one byte reaches the device: the exact
    /// on-device signature of the duckduckgo.com failure. Reproduced on macOS
    /// with a `kSecClassIdentity` lookup that returned an identity whose key
    /// was not the leaf's: same error, same state, no ServerHello; the same
    /// keychain-backed key correctly paired with the leaf completed the
    /// handshake. So check both things here, before the identity is cached:
    /// the identity's certificate is byte-for-byte the leaf just minted, and
    /// its private key signs the way boringssl will ask it to. A failure is
    /// thrown with the detail (which certificate came back, why signing
    /// failed) so runSession's catch records it in Settings via dropSession.
    private static func verifyUsable(_ id: SecIdentity, expectedLeafDER: Data, domain: String) throws {
        var certRef: SecCertificate?
        SecIdentityCopyCertificate(id, &certRef)
        guard let idCert = certRef else {
            throw TLSInterceptorError.identityMismatch("identity for \(domain) has no certificate")
        }
        let idDER = SecCertificateCopyData(idCert) as Data
        guard idDER == expectedLeafDER else {
            let got = SecCertificateCopySubjectSummary(idCert) as String? ?? "<unreadable>"
            throw TLSInterceptorError.identityMismatch(
                "identity lookup for \(domain) returned certificate '\(got)' (\(idDER.count) B), not the minted leaf (\(expectedLeafDER.count) B)")
        }
        var keyRef: SecKey?
        SecIdentityCopyPrivateKey(id, &keyRef)
        guard let key = keyRef else {
            throw TLSInterceptorError.identityKeyUnusable("identity for \(domain) has no private key")
        }
        let attrs = (SecKeyCopyAttributes(key) as? [String: Any]) ?? [:]
        let keyClass = String(describing: attrs[kSecAttrKeyClass as String] ?? "?")
        let canSign  = String(describing: attrs[kSecAttrCanSign as String] ?? "?")
        let algorithm: SecKeyAlgorithm = .ecdsaSignatureDigestX962SHA256   // what boringssl asks for
        guard SecKeyIsAlgorithmSupported(key, .sign, algorithm) else {
            throw TLSInterceptorError.identityKeyUnusable(
                "key for \(domain) reports ECDSA-SHA256 signing unsupported (keyClass=\(keyClass) canSign=\(canSign))")
        }
        var cfErr: Unmanaged<CFError>?
        let digest = Data(count: 32)
        guard SecKeyCreateSignature(key, algorithm, digest as CFData, &cfErr) != nil else {
            let reason = cfErr.map { String(describing: $0.takeRetainedValue()) } ?? "unknown error"
            throw TLSInterceptorError.identityKeyUnusable(
                "test signature with key for \(domain) failed: \(reason) (keyClass=\(keyClass) canSign=\(canSign))")
        }
    }

    func purge() {
        cacheLock.lock()
        let domains = Array(cache.keys)
        cache.removeAll()
        insertionOrder.removeAll()
        cacheLock.unlock()
        domainLocksLock.lock()
        domainLocks.removeAll()
        domainLocksLock.unlock()
        KeychainStore.deleteAllLeafItems(domains: domains)
    }
}

// MARK: - Error types

enum TLSInterceptorError: Error, LocalizedError {
    case caKeyMissing
    case caCertMissing
    case cannotExtractPublicKey
    case certCreationFailed
    case identityLookupFailed
    // The identity the keychain handed back is not usable as a TLS server
    // identity for this leaf: wrong certificate, or a private key that can't
    // produce the ECDSA signature the handshake needs. See
    // LeafCertCache.verifyUsable for why either one presents on device as
    // "-9858: handshake failed" with the connection still `.preparing`.
    case identityMismatch(String)
    case identityKeyUnusable(String)
    case handshakeFailed(OSStatus)
    case upstreamFailed
    var errorDescription: String? {
        switch self {
        case .caKeyMissing:            return "CA private key not found in keychain"
        case .caCertMissing:           return "CA certificate not found in keychain (or its subject could not be read)"
        case .cannotExtractPublicKey:  return "Cannot extract public key from leaf private key"
        case .certCreationFailed:      return "Failed to create leaf certificate"
        case .identityLookupFailed:    return "Cannot find SecIdentity for leaf cert+key pair"
        case .identityMismatch(let d): return "Leaf identity mismatch: \(d)"
        case .identityKeyUnusable(let d): return "Leaf identity key unusable: \(d)"
        case .handshakeFailed(let s):  return "TLS handshake failed (OSStatus \(s))"
        case .upstreamFailed:          return "Upstream TLS connection failed"
        }
    }
}

// MARK: - TLSSession

final class TLSSession {
    /// Unique within the tunnel process and rising, so no two connections of a capture share one.
    let sessionNumber: UInt64
    let key: SessionKey
    let srcIP: String
    let dstIP: String
    let dstPort: UInt16
    let certCache: LeafCertCache
    /// The device's side of the connection. The interceptor keeps it after this session closed.
    let stream: DeviceStream
    private let logger = Logger(subsystem: "com.mDNSShark.PacketTunnel", category: "TLSInterceptor")

    // `stage` names the last step runSession reached, so close() can report where a session died. The receive chains and
    // state handlers write it from other threads, hence the lock. `t0`/`elapsedMs` timestamp each log line.
    private var _stage = "opened"
    private let stageLock = NSLock()
    private var _sessionClosed = false
    private var sessionClosed: Bool { stageLock.lock(); defer { stageLock.unlock() }; return _sessionClosed }
    private var stage: String {
        get { stageLock.lock(); defer { stageLock.unlock() }; return _stage }
        set { stageLock.lock(); defer { stageLock.unlock() }; _stage = newValue }
    }
    // Last non-ready state either bridge connection reported after
    // runSession handed off to the receive chains. The receive callbacks
    // only see a generic NWError when a connection dies; the state handler
    // saw the specific one (e.g. the TLS alert code). Same threading as
    // `stage`, same lock.
    private var _lastBridgeFailure: String?
    private var lastBridgeFailure: String? {
        get { stageLock.lock(); defer { stageLock.unlock() }; return _lastBridgeFailure }
        set { stageLock.lock(); defer { stageLock.unlock() }; _lastBridgeFailure = newValue }
    }
    // Set only when the real upstream server has actually sent back
    // application data that we relayed toward the device. Distinct from
    // `stage == "decrypting"`, which flips true the moment the device's
    // *request* is first decrypted and then never resets. Using stage alone
    // in recordBridgeEnd meant any errorless upstream/device-facing EOF after
    // that point was assumed to be a normal finished exchange even if zero
    // response bytes had ever gone back, silently hiding a real stall (seen
    // on-device: full handshake, request relayed, "Last:" stays blank, no
    // response ever reaches Safari).
    // Same lock as `stage`/`lastBridgeFailure`: written from
    // receiveFromUpstream's completion (upstream connection's queue), read
    // from recordBridgeEnd (reachable from either connection's completion,
    // both on .global()); an unguarded var here would be a real data race.
    private var _upstreamRespondedWithData = false
    private var upstreamRespondedWithData: Bool {
        get { stageLock.lock(); defer { stageLock.unlock() }; return _upstreamRespondedWithData }
        set { stageLock.lock(); defer { stageLock.unlock() }; _upstreamRespondedWithData = newValue }
    }
    // Set when upstream finished cleanly so proxyToDevice closes on loopback EOF, written on upstream's queue and read on the proxyToDevice thread, hence the same stageLock.
    private var _drainingToDevice = false
    private var drainingToDevice: Bool {
        get { stageLock.lock(); defer { stageLock.unlock() }; return _drainingToDevice }
        set { stageLock.lock(); defer { stageLock.unlock() }; _drainingToDevice = newValue }
    }
    // Set on runSession's thread and read by the receive chains and close(), hence the same stageLock.
    private var _meta: TLSSessionMeta?
    private var meta: TLSSessionMeta? {
        get { stageLock.lock(); defer { stageLock.unlock() }; return _meta }
        set { stageLock.lock(); defer { stageLock.unlock() }; _meta = newValue }
    }
    // Set once the device's bytes go to the server. Before that the device can only have sent its ClientHello.
    private var _isRelaying = false
    private var isRelaying: Bool {
        get { stageLock.lock(); defer { stageLock.unlock() }; return _isRelaying }
        set { stageLock.lock(); defer { stageLock.unlock() }; _isRelaying = newValue }
    }
    /// Bytes handed to the server's connection. Only the one chain that sends them uses it.
    private var sentUpstream = 0
    private var _closeReason: CloseReason?
    private var closeReason: CloseReason? { stageLock.lock(); defer { stageLock.unlock() }; return _closeReason }
    private let events: TLSSessionEvents
    private let t0 = Date()
    private var elapsedMs: Int { Int(Date().timeIntervalSince(t0) * 1000) }
    private lazy var tag = "\(srcIP):\(key.srcPort)→\(dstIP):\(dstPort)"

    /// Cancels the listener, connections and loopback socket. Each step belongs to a resource made so far.
    private var releases: [() -> Void] = []

    // Set by TLSInterceptor.openSession right after construction. close() was
    // previously only ever removed from TLSInterceptor.sessions by the
    // device-FIN/RST path (closeSession(for:)): a session that closes itself
    // (e.g. one of the bounded listener/accept/upstream timeouts) left a dead
    // entry keyed by the same 4-tuple, so a device SYN retransmit on that key
    // found hasSession(for:) still true and PacketForwarder just logged it
    // instead of ever retrying the handshake; the flow stayed wedged until
    // the device gave up, reproducing the exact hang this file's diagnostics
    // exist to catch.
    var onClosed: (() -> Void)?

    init(sessionNumber: UInt64, key: SessionKey, srcIP: String, dstIP: String, dstPort: UInt16,
         stream: DeviceStream, certCache: LeafCertCache, events: TLSSessionEvents) {
        self.sessionNumber = sessionNumber
        self.events    = events
        self.key       = key
        self.srcIP     = srcIP
        self.dstIP     = dstIP
        self.dstPort   = dstPort
        self.stream    = stream
        self.certCache = certCache
    }

    // Records *why* a session was dropped, not just that one was. The
    // Settings screen already shows a running drop count
    // (SharedSettings.tlsInterceptorDropCount) with no reason attached, and
    // on-device Console access has repeatedly been unreliable for reading
    // the per-guard debug log lines below. This makes the last failure
    // visible from the app itself.
    // `isFailure` is false for a drop that is counted here but is not why the connection ended.
    private func dropSession(_ reason: String, isFailure: Bool = true) {
        // The device hung up first, so what fails afterwards is not a drop.
        guard !sessionClosed, closeReason != .deviceClosed else { return }
        if isFailure { setCloseReason(.failed(reason)) }
        SharedSettings.tlsInterceptorLastError = reason
        SharedSettings.incrementDropCount()
    }

    /// The first reason wins, because a close makes both receive chains end with errors of their own.
    func setCloseReason(_ reason: CloseReason) {
        stageLock.lock(); defer { stageLock.unlock() }
        if _closeReason == nil { _closeReason = reason }
    }

    // The two receive chains (receiveFromTLS / receiveFromUpstream) are the
    // only paths after the ClientHello that used to close() without going
    // through dropSession, so a session dying in the bridge phase (e.g.
    // the device-facing TLS handshake failing before a ServerHello ever
    // left) incremented nothing and left "Last:" blank in Settings, while
    // the packet capture showed every attempt ending in our FIN. Seen on
    // device: 20+ consecutive duckduckgo.com sessions, each closed ~100 ms
    // after the ClientHello (right after the upstream connect), zero
    // diagnostics. Records the reason unless this callback is merely the
    // echo of a close() that already happened (cancel() makes both chains
    // end with an error), or the exchange had genuinely finished.
    private func recordBridgeEnd(side: String, isDone: Bool, error: NWError?, state: NWConnection.State) {
        guard !sessionClosed else { return }
        let stage = self.stage
        // A clean EOF is the normal end of an HTTP exchange only if the
        // upstream server actually sent back application data at some point.
        // `stage == "decrypting"` (the old check here) flips true the
        // moment the device's own *request* is first decrypted and never
        // resets, so it can't tell "exchange finished" apart from "upstream
        // silently never responded."
        if error == nil && upstreamRespondedWithData { return }
        let failure = lastBridgeFailure.map { " last=\($0)" } ?? ""
        // "bridged" without an error is a connection opened ahead of need and never used, which is not a failure.
        dropSession("\(side) ended at stage=\(stage): isDone=\(isDone) error=\(error.map { String(describing: $0) } ?? "none") state=\(state)\(failure) respondedWithData=\(upstreamRespondedWithData)",
                    isFailure: error != nil || stage != "bridged")
    }

    /// Every way a session ends comes through here. The stream sends what it still holds, then its FIN.
    func close() {
        stageLock.lock()
        let alreadyClosed = _sessionClosed
        _sessionClosed = true
        let releases = self.releases
        self.releases = []
        stageLock.unlock()
        guard !alreadyClosed else { return }

        onClosed?()
        events.closed(sessionNumber, meta, closeReason)
        logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms close() at stage=\(self.stage, privacy: .public)")
        stream.close()

        releases.forEach { $0() }
    }

    /// The device's FIN: its last bytes still go to the server, then the session closes.
    func deviceFinished() {
        setCloseReason(.deviceClosed)
        if isRelaying { closeSoon() } else { close() }
    }

    /// A server that takes the last bytes slowly, or not at all, may not hold the session for longer.
    private func closeSoon() {
        DispatchQueue.global().asyncAfter(deadline: .now() + 5) { [weak self] in self?.close() }
    }

    /// Closes after the last send to the server. iOS drops what `cancel()` finds beyond the 128 KB socket buffer, even when
    /// `contentProcessed` came, so a session that sent more than a little gives it time to go out.
    private func closeAfterLastSend() {
        // The drain's cancel() ends the read from the device before proxyToDevice has read the last records, so that thread owns the close.
        guard !drainingToDevice else { return }
        guard sentUpstream >= 65_536 else { return close() }
        DispatchQueue.global().asyncAfter(deadline: .now() + 2) { [weak self] in
            guard let self, !self.drainingToDevice else { return }
            self.close()
        }
    }

    /// Has close() run `release`. When the session closed meanwhile it runs at once and the answer is false.
    private func releaseOnClose(_ release: @escaping () -> Void) -> Bool {
        stageLock.lock()
        let isOpen = !_sessionClosed
        if isOpen { releases.append(release) }
        stageLock.unlock()
        if !isOpen { release() }
        return isOpen
    }

    /// Closes once nothing is on its way to the device any more: the loopback connection can still hold bytes that a slow reader has not made room for.
    private func closeWhenIdle(for seconds: TimeInterval) {
        DispatchQueue.global().asyncAfter(deadline: .now() + seconds) { [weak self] in
            guard let self, !self.sessionClosed else { return }
            if self.stream.isIdle(for: seconds) { self.close() } else { self.closeWhenIdle(for: seconds) }
        }
    }

    func start() {
        Thread.detachNewThread { self.runSession() }
    }

    // MARK: - Session runner

    private func runSession() {
        // Left in place for deviceToProxy.
        let snapshot = stream.peekInbound(atLeast: 6, timeout: 10)
        guard !sessionClosed else { return }

        let parsedSNI = parseSNI(from: snapshot)
        let sni = parsedSNI ?? dstIP
        meta = TLSSessionMeta(sni: sni, dstIP: dstIP, dstPort: dstPort, openedAt: t0)
        // Empty snapshot here == the 10s wait expired with nothing from the
        // device: the SYN-ACK was never accepted (or Safari never sent a
        // ClientHello). Note the session still proceeds with sni=dstIP, so a
        // cert gets minted for a bare IP and the upstream connect still runs.
        stage = "clientHelloWait"
        logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms ClientHello wait done: \(snapshot.count) bytes buffered, sni=\(parsedSNI ?? "<none, using dstIP>", privacy: .private(mask: .hash))")

        let lowerHost = sni.lowercased()
        if SharedSettings.tlsBypassList.contains(where: {
            let d = $0.lowercased()
            return lowerHost == d || lowerHost.hasSuffix(".\(d)")
        }) {
            stage = "bypassed"
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] sni=\(sni, privacy: .private(mask: .hash)) is on the bypass list; relaying untouched")
            runPassthrough(sni: sni)
            return
        }

        stage = "identity"
        let identity: SecIdentity
        do {
            identity = try certCache.identity(for: sni)
        } catch {
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms DROP: leaf identity for \(sni, privacy: .private(mask: .hash)) failed: \(String(describing: error), privacy: .public)")
            dropSession("Leaf certificate for \(sni) failed: \(error.localizedDescription)")
            close(); return
        }
        logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms leaf identity ready for \(sni, privacy: .private(mask: .hash))")
        guard !sessionClosed else { return }

        // Build NWListener with the per-domain leaf identity
        let tlsOpts = NWProtocolTLS.Options()
        guard let secIdent = sec_identity_create(identity) else {
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] DROP: sec_identity_create returned nil")
            dropSession("sec_identity_create returned nil for \(sni)")
            close(); return
        }
        sec_protocol_options_set_local_identity(tlsOpts.securityProtocolOptions, secIdent)
        sec_protocol_options_set_peer_authentication_required(
            tlsOpts.securityProtocolOptions, false)

        let listenerParams = NWParameters(tls: tlsOpts, tcp: NWProtocolTCP.Options())

        // Pin the listener to loopback explicitly. Left at its default the
        // listener binds the wildcard address, and inside a packet-tunnel
        // provider that is not a neutral choice: NECP's VPN-loop-prevention
        // policy scopes this process's sockets to the physical interface
        // (en0/pdp_ip0) so the provider's own traffic never re-enters the
        // tunnel. A wildcard-bound listener gets that scope (the kernel's
        // loopback bypass only applies to sockets whose local/remote
        // address is loopback or that are bound to lo0, not to 0.0.0.0),
        // and every connection it accepts inherits it (xnu tcp_input:
        // "Inherit INP_BOUND_IF from listener"). The accepted socket's
        // SYN-ACK to 127.0.0.1 then fails source-interface selection in
        // ip_output (127.0.0.1 is not an address of en0 → EADDRNOTAVAIL)
        // and is dropped silently, so posixConnect below sees no reply and
        // fails with ETIMEDOUT (errno 60), the exact reason recorded in
        // SharedSettings.tlsInterceptorLastError on device, 91/91 drops.
        // Refused (61) would have meant "no listener"; timed out means
        // "listener heard us and could not answer". Both settings below
        // put the listener on the loopback path the kernel exempts from
        // scoping: a loopback local address takes NECP's loopback bypass,
        // and an lo0 scope is treated as unscoped for routing.
        listenerParams.requiredInterfaceType = .loopback
        listenerParams.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)

        stage = "listenerCreate"
        let lst: NWListener
        do { lst = try NWListener(using: listenerParams) } catch {
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] DROP: NWListener init threw: \(String(describing: error), privacy: .public)")
            dropSession("NWListener init threw: \(error.localizedDescription)")
            close(); return
        }
        guard releaseOnClose({ lst.cancel() }) else { return }

        // Wait for listener to be ready and capture the ephemeral port
        stage = "listenerReadyWait"
        let listenerSem = DispatchSemaphore(value: 0)
        var listenerPort: UInt16 = 0
        lst.stateUpdateHandler = { [weak self, weak lst] state in
            switch state {
            case .ready:
                listenerPort = lst?.port?.rawValue ?? 0
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] +\(self?.elapsedMs ?? -1)ms NWListener ready on 127.0.0.1:\(listenerPort)")
                listenerSem.signal()
            case .failed(let err):
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] NWListener FAILED: \(String(describing: err), privacy: .public)")
                listenerSem.signal()
            case .cancelled:
                listenerSem.signal()
            case .waiting(let err):
                // Never signals the semaphore; if this is the last line for
                // a session, runSession's thread is parked on listenerSem.
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] NWListener waiting (thread stays blocked): \(String(describing: err), privacy: .public)")
            default: break
            }
        }

        // Capture the first accepted NWConnection (our POSIX-bridge connection)
        let acceptSem = DispatchSemaphore(value: 0)
        var acceptedConn: NWConnection?
        lst.newConnectionHandler = { [weak self, weak lst] conn in
            lst?.cancel()       // one connection is all we need
            if self?.releaseOnClose({ conn.cancel() }) == true { acceptedConn = conn } else { conn.cancel() }
            acceptSem.signal()
        }

        lst.start(queue: .global())
        // Bounded, not .wait() forever: .waiting never signals this
        // semaphore, so an unbounded wait here would park this thread
        // permanently on a listener that never becomes ready; the device
        // would then sit unacknowledged until its own connect timeout (seen
        // on-device: Safari gives up after ~30s with nothing from us).
        if listenerSem.wait(timeout: .now() + 5) == .timedOut {
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms DROP: NWListener never became ready within 5s (stuck in .waiting or never signaled)")
            dropSession("NWListener never became ready within 5s")
            close(); return
        }

        guard listenerPort > 0, !sessionClosed else {
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] DROP: listener not usable: port=\(listenerPort) sessionClosed=\(self.sessionClosed)")
            dropSession("Listener not usable (port=\(listenerPort) sessionClosed=\(sessionClosed))")
            close(); return
        }

        // POSIX socket - connects to NWListener on loopback, bridging raw bytes to TLS
        stage = "posixConnect"
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] DROP: socket() failed errno=\(errno)")
            dropSession("socket() failed errno=\(errno)")
            close(); return
        }
        // A send() racing close()'s shutdown or the cancelled loopback peer must fail with EPIPE instead of killing the extension with SIGPIPE.
        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len    = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port   = listenerPort.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        // Bounded like every other wait in this function. A blocking
        // connect() whose SYN gets no answer sits in the kernel for its
        // full SYN-retransmit budget (~75s on iOS) before ETIMEDOUT; on
        // device that parked this thread and left the device's socket
        // hanging for over a minute per session. Non-blocking connect +
        // poll() gives it the same 5s the listener/accept waits get. The
        // fd is put back into blocking mode on success because
        // deviceToProxy/proxyToDevice rely on blocking send/recv.
        let savedFlags = fcntl(fd, F_GETFL)
        _ = fcntl(fd, F_SETFL, savedFlags | O_NONBLOCK)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        // Read errno before anything else runs: the previous version logged
        // and close()d first, both of which may overwrite it, so the value
        // that reached the Settings diagnostic was not guaranteed to be
        // connect()'s own.
        var connectErrno: Int32 = (rc == 0) ? 0 : errno
        if rc != 0 && connectErrno == EINPROGRESS {
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let ready = poll(&pfd, 1, 5000)
            if ready == 0 {
                connectErrno = ETIMEDOUT
            } else if ready < 0 {
                connectErrno = errno
            } else {
                var soErr: Int32 = 0
                var soLen = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen)
                connectErrno = soErr
            }
        }
        _ = fcntl(fd, F_SETFL, savedFlags)

        guard connectErrno == 0 else {
            let desc = String(cString: strerror(connectErrno))
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms DROP: connect(127.0.0.1:\(listenerPort)) failed errno=\(connectErrno) (\(desc, privacy: .public))")
            Darwin.close(fd)
            dropSession("connect(127.0.0.1:\(listenerPort)) failed errno=\(connectErrno) (\(desc))")
            close(); return
        }
        // The number may be reused as soon as it is closed, so that waits for this thread, both bridge threads and close().
        let fdUsers = DispatchGroup()
        fdUsers.enter()
        defer { fdUsers.leave() }
        fdUsers.notify(queue: .global()) { Darwin.close(fd) }
        fdUsers.enter()
        guard releaseOnClose({ shutdown(fd, SHUT_RDWR); fdUsers.leave() }) else { return }

        // Wait for NWListener to accept our POSIX connection. Pure loopback,
        // so this should be near-instant; bounded anyway for the same
        // reason as listenerSem above: a stuck accept must not park this
        // thread forever.
        stage = "acceptWait"
        if acceptSem.wait(timeout: .now() + 5) == .timedOut {
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms DROP: loopback accept never happened within 5s")
            dropSession("Loopback accept never happened within 5s")
            close(); return
        }
        guard let tlsConn = acceptedConn, !sessionClosed else {
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] DROP: no accepted connection: accepted=\(acceptedConn != nil) sessionClosed=\(self.sessionClosed)")
            dropSession("No accepted loopback connection (accepted=\(acceptedConn != nil))")
            close(); return
        }
        logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms loopback bridge accepted")

        // Connect to the real upstream TLS server.
        //
        // Connect to the IP the device itself chose (dstIP): the exact
        // server the device resolved, with no second DNS lookup and no risk
        // of a CDN handing this process a different edge. But give the TLS
        // layer the real hostname from the device's ClientHello. Without it
        // the endpoint is an IP literal, Network.framework sends no SNI, and
        // the server's default certificate cannot match an IP. Reproduced on
        // macOS 26 against 52.149.246.39 (Safari's duckduckgo.com endpoint):
        // the bare-IP connection goes `.waiting(-9808: bad certificate
        // format)` within ~400ms and stays there indefinitely. It never
        // reaches `.failed` (since macOS 13 / iOS 16 establishment-time
        // failures are surfaced as `.waiting`, not `.failed`), so the old
        // handler, which only signaled on `.ready`/`.failed`, left every
        // session to die at the 10s timeout below. The same IP with
        // sec_protocol_options_set_tls_server_name(sni) is `.ready` in
        // ~100ms and the negotiated TLS metadata reports server_name == sni:
        // the name drives both the SNI extension and certificate hostname
        // validation (the header describes it as overriding "the server name
        // obtained from the endpoint"; Apple DTS recommends it for exactly
        // this connect-by-IP-with-separate-SNI case). Only set when the
        // device's ClientHello actually carried an SNI; `sni` falls back to
        // dstIP otherwise, and an IP literal is not a legal SNI value
        // (RFC 6066 §3).
        stage = "upstreamConnect"
        let upstreamTLS = NWProtocolTLS.Options()
        if parsedSNI != nil {
            sec_protocol_options_set_tls_server_name(upstreamTLS.securityProtocolOptions, sni)
        }
        // LAN self-signed certs fail the default trust check and the device-facing ServerHello
        // never goes out, so skip verification only for private IPs with no SNI, an IP SNI, or a local name.
        let privateOctets = dstIP.split(separator: ".").compactMap { UInt8($0) }
        let isPrivateDst = privateOctets.count == 4 && (privateOctets[0] == 10
            || (privateOctets[0] == 172 && (16...31).contains(privateOctets[1]))
            || (privateOctets[0] == 192 && privateOctets[1] == 168)
            || (privateOctets[0] == 169 && privateOctets[1] == 254))
        let lowerSNI = parsedSNI?.lowercased()
        let isLocalSNI = lowerSNI.map { $0 == dstIP || $0.hasSuffix(".local") || !$0.contains(".") } ?? true
        let skipsVerification = isPrivateDst && isLocalSNI
        if skipsVerification {
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] upstream verification bypassed for private destination \(self.dstIP, privacy: .private(mask: .hash))")
            sec_protocol_options_set_verify_block(upstreamTLS.securityProtocolOptions, { _, _, complete in
                complete(true)
            }, DispatchQueue.global())
        }
        let upstreamConn = NWConnection(
            host: NWEndpoint.Host(dstIP),
            port: NWEndpoint.Port(rawValue: dstPort)!,
            using: NWParameters(tls: upstreamTLS, tcp: NWProtocolTCP.Options())
        )
        guard releaseOnClose({ upstreamConn.cancel() }) else { return }
        let upstreamSem = DispatchSemaphore(value: 0)
        // Last state seen before any `.cancelled`, for the timeout diagnostic
        // below. Network.framework only ever reports `.cancelled` for a
        // connection "cancelled by the caller" (connection.h), and the sole
        // caller here is close() → upstream.cancel(). A timeout that reads
        // `.cancelled` therefore means something closed this session from
        // outside runSession (device FIN/RST via closeSession, or stop())
        // before the wait expired; on device that showed up as "never
        // became ready within 10s (cancelled)", hiding what the connection
        // had actually been doing. Written on the connection's queue, read
        // on this thread, hence the lock.
        let upstreamStateLock = NSLock()
        var lastUpstreamState = "none"
        upstreamConn.stateUpdateHandler = { [weak self] state in
            if case .cancelled = state {} else {
                upstreamStateLock.lock()
                lastUpstreamState = String(describing: state)
                upstreamStateLock.unlock()
            }
            switch state {
            case .ready:
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] +\(self?.elapsedMs ?? -1)ms upstream TLS to \(self?.dstIP ?? "?", privacy: .private(mask: .hash)) READY")
                upstreamSem.signal()
            case .failed(let err):
                self?.lastBridgeFailure = "upstream failed: \(err)"
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] +\(self?.elapsedMs ?? -1)ms upstream TLS to \(self?.dstIP ?? "?", privacy: .private(mask: .hash)) FAILED: \(String(describing: err), privacy: .public)")
                upstreamSem.signal()
            case .waiting(.tls(let status)):
                // A TLS-layer error (trust, protocol) is terminal in
                // practice (no path change will make the server's
                // certificate match), but it arrives as `.waiting`, not
                // `.failed` (see above). Signal so the guard below reports
                // the real reason at once instead of after the 10s wait.
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] +\(self?.elapsedMs ?? -1)ms upstream TLS to \(self?.dstIP ?? "?", privacy: .private(mask: .hash)) waiting on TLS error (treated as failed): \(status)")
                upstreamSem.signal()
            case .waiting(let err):
                self?.lastBridgeFailure = "upstream waiting: \(err)"
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] +\(self?.elapsedMs ?? -1)ms upstream TLS to \(self?.dstIP ?? "?", privacy: .private(mask: .hash)) waiting (thread stays blocked): \(String(describing: err), privacy: .public)")
            case .cancelled:
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] upstream cancelled")
                upstreamSem.signal()
            default: break
            }
        }
        upstreamConn.start(queue: .global())
        // `.waiting` with a non-TLS error (no route, slow TCP handshake to
        // the real destination) still never signals this semaphore;
        // bounded for the same reason as listenerSem above. 10s, longer
        // than the loopback-only waits, since this is a real network
        // connection.
        if upstreamSem.wait(timeout: .now() + 10) == .timedOut {
            upstreamStateLock.lock(); let last = lastUpstreamState; upstreamStateLock.unlock()
            let closedExternally = sessionClosed
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms DROP: upstream never became ready within 10s (state=\(String(describing: upstreamConn.state), privacy: .public) last=\(last, privacy: .public) closedExternally=\(closedExternally))")
            dropSession("Upstream to \(dstIP):\(dstPort) (sni \(sni)) never became ready within 10s (\(upstreamConn.state); last=\(last); closedExternally=\(closedExternally))")
            close(); return
        }

        guard case .ready = upstreamConn.state else {
            logger.debug("[\(self.tag, privacy: .private(mask: .hash))] DROP: upstream not ready (state=\(String(describing: upstreamConn.state), privacy: .public))")
            dropSession("Upstream to \(dstIP):\(dstPort) (sni \(sni)) not ready (\(upstreamConn.state))")
            close(); return
        }
        meta?.upstreamVerified = !skipsVerification

        // Start the NWListener-accepted connection (triggers TLS handshake with POSIX client)
        // This is the device-facing TLS *server*. `.ready` here means the
        // device's TLS client finished the handshake against our leaf cert
        // (so it trusted the CA). `.failed` with a peer-alert error is the
        // device rejecting the cert; that's the signature of a genuine
        // untrusted-CA rejection, as opposed to a transport-level stall.
        stage = "deviceTLSHandshake"
        tlsConn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.stage = "bridged"
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] +\(self?.elapsedMs ?? -1)ms device-facing TLS READY: device completed handshake with our leaf cert")
            case .failed(let err):
                self?.lastBridgeFailure = "device-facing TLS failed: \(err)"
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] +\(self?.elapsedMs ?? -1)ms device-facing TLS FAILED: \(String(describing: err), privacy: .public)")
            case .waiting(let err):
                self?.lastBridgeFailure = "device-facing TLS waiting: \(err)"
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] device-facing TLS waiting: \(String(describing: err), privacy: .public)")
            case .cancelled:
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] device-facing TLS cancelled")
            default: break
            }
        }
        tlsConn.start(queue: .global())
        logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms bridge threads starting")

        isRelaying = true
        // Thread A: drain the stream → POSIX fd (device bytes → NWListener TLS input)
        fdUsers.enter()
        Thread.detachNewThread { self.deviceToProxy(fd: fd); fdUsers.leave() }

        // Thread B: POSIX fd recv → IP packets to device (NWListener TLS output → device)
        fdUsers.enter()
        Thread.detachNewThread { self.proxyToDevice(fd: fd); fdUsers.leave() }

        // Async receive chains (independent directions, both started before returning)
        receiveFromTLS(tlsConn: tlsConn, sni: sni, upstream: upstreamConn)
        receiveFromUpstream(upstream: upstreamConn, tlsConn: tlsConn)
    }

    // MARK: - Bypass passthrough

    // Bypass-listed SNI: relay the device's bytes (the buffered ClientHello
    // first) to the real server over plain TCP and copy replies back, so the
    // device negotiates TLS end to end and nothing is decrypted or reported.
    private func runPassthrough(sni: String) {
        stage = "passthroughConnect"
        guard let port = NWEndpoint.Port(rawValue: dstPort) else { close(); return }
        let conn = NWConnection(host: NWEndpoint.Host(dstIP), port: port,
                                using: NWParameters(tls: nil, tcp: NWProtocolTCP.Options()))
        guard releaseOnClose({ conn.cancel() }) else { return }
        let readySem = DispatchSemaphore(value: 0)
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready, .failed, .cancelled: readySem.signal()
            case .waiting(let err):
                self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] passthrough upstream waiting: \(String(describing: err), privacy: .public)")
            default: break
            }
        }
        conn.start(queue: .global())
        // `.waiting` never signals, so bound the wait like the intercepted path.
        _ = readySem.wait(timeout: .now() + 10)
        guard case .ready = conn.state, !sessionClosed else {
            if !sessionClosed {
                dropSession("Bypass passthrough to \(dstIP):\(dstPort) (sni \(sni)) not ready (\(conn.state))")
            }
            close(); return
        }
        stage = "passthrough"
        logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms passthrough upstream READY")

        isRelaying = true
        Thread.detachNewThread { self.devicePassthroughLoop(to: conn) }
        passthroughReceive(from: conn)
    }

    // Device bytes → upstream, unmodified.
    private func devicePassthroughLoop(to conn: NWConnection) {
        while !sessionClosed {
            guard let chunk = stream.takeInbound(timeout: 30) else {
                guard stream.isInboundFinished else { continue }
                // Runs after every send above.
                conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                          completion: .contentProcessed { [weak self] _ in self?.closeAfterLastSend() })
                return
            }
            sentUpstream += chunk.count
            autoreleasepool {
                conn.send(content: chunk, completion: .contentProcessed { [weak self] err in
                    self?.stream.finishedInbound(chunk.count)
                    if err != nil { self?.close() }
                })
            }
        }
    }

    // Upstream bytes → device; any end of stream closes the session.
    private func passthroughReceive(from conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65535) { [weak self] data, _, isDone, error in
            guard let self else { return }
            let readsOn = !isDone && error == nil && !self.sessionClosed
            autoreleasepool {
                self.stream.write(data ?? Data()) { [weak self] in
                    if readsOn { self?.passthroughReceive(from: conn) }
                }
            }
            if !readsOn { self.close() }
        }
    }

    // MARK: - Data paths

    // Device bytes → POSIX fd (feeds the NWListener TLS state machine)
    private func deviceToProxy(fd: Int32) {
        while !sessionClosed {
            guard let chunk = stream.takeInbound(timeout: 30) else {
                guard stream.isInboundFinished else { continue }
                // The device-facing TLS connection reads what is left, then the end, and receiveFromTLS closes.
                shutdown(fd, SHUT_WR)
                return
            }
            chunk.withUnsafeBytes { ptr in
                guard let base = ptr.baseAddress else { return }
                var offset = 0
                while offset < chunk.count && !sessionClosed {
                    let n = Darwin.send(fd, base.advanced(by: offset),
                                        chunk.count - offset, 0)
                    if n <= 0 { return }
                    offset += n
                }
            }
            // This may write a packet; see proxyToDevice for the pool.
            autoreleasepool { stream.finishedInbound(chunk.count) }
        }
    }

    // POSIX fd → IP+TCP packets to device (NWListener TLS-encrypted output → device)
    private func proxyToDevice(fd: Int32) {
        var buf = [UInt8](repeating: 0, count: 16384)
        while !sessionClosed {
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            if n <= 0 { break }
            // Without a pool this thread keeps every packet it wrote until the connection ends, and iOS ends the tunnel at about 50 MB.
            autoreleasepool { stream.write(Data(buf.prefix(n))) }
        }
        // Loopback EOF during a drain means every response byte and the close_notify already went into the stream.
        if drainingToDevice { close() }
    }

    // NWListener plaintext → callback + upstream send
    private func receiveFromTLS(tlsConn: NWConnection, sni: String, upstream: NWConnection) {
        tlsConn.receive(minimumIncompleteLength: 1, maximumLength: 65535) { [weak self] data, _, isDone, error in
            guard let self else { return }
            // The next read waits until this chunk was taken, so a fast sender cannot fill the tunnel's memory.
            let readsOn = !isDone && error == nil && !self.sessionClosed
            if let data, !data.isEmpty {
                if self.stage != "decrypting" {
                    self.stage = "decrypting"
                    self.logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms first decrypted request bytes from device: \(data.count) bytes for \(sni, privacy: .private(mask: .hash))")
                } else {
                    self.logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms decrypted request chunk from device: \(data.count) bytes for \(sni, privacy: .private(mask: .hash))")
                }
                if let meta = self.meta { self.events.decrypted(self.sessionNumber, .request, data, meta) }
                self.sentUpstream += data.count
                upstream.send(content: data, completion: .contentProcessed { [weak self] sendError in
                    if let sendError {
                        self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] upstream.send failed: \(String(describing: sendError), privacy: .public)")
                    }
                    if readsOn { self?.receiveFromTLS(tlsConn: tlsConn, sni: sni, upstream: upstream) } else { self?.closeAfterLastSend() }
                })
            }
            if readsOn {
                if data?.isEmpty != false { self.receiveFromTLS(tlsConn: tlsConn, sni: sni, upstream: upstream) }
            } else {
                self.logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms device-facing TLS receive ended: isDone=\(isDone) error=\(String(describing: error), privacy: .public)")
                self.recordBridgeEnd(side: "Device-facing TLS for \(sni)", isDone: isDone, error: error, state: tlsConn.state)
                if isDone, error == nil { self.setCloseReason(.deviceClosed) }
                // With data, the send above closes once the server has it.
                if data?.isEmpty != false { self.closeAfterLastSend() } else if !self.drainingToDevice { self.closeSoon() }
            }
        }
    }

    // Upstream response → NWListener (re-encrypts and sends through POSIX fd to device)
    private func receiveFromUpstream(upstream: NWConnection, tlsConn: NWConnection) {
        upstream.receive(minimumIncompleteLength: 1, maximumLength: 65535) { [weak self] data, _, isDone, error in
            guard let self else { return }
            // The next read waits until this chunk was taken, so a fast sender cannot fill the tunnel's memory.
            let readsOn = !isDone && error == nil && !self.sessionClosed
            if let data, !data.isEmpty {
                if !self.upstreamRespondedWithData {
                    self.upstreamRespondedWithData = true
                    self.logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms first response bytes from upstream \(self.dstIP, privacy: .private(mask: .hash)):\(self.dstPort): \(data.count) bytes")
                } else {
                    self.logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms response chunk from upstream: \(data.count) bytes")
                }
                if let meta = self.meta { self.events.decrypted(self.sessionNumber, .response, data, meta) }
                tlsConn.send(content: data, completion: .contentProcessed { [weak self] sendError in
                    if let sendError {
                        self?.logger.debug("[\(self?.tag ?? "?", privacy: .private(mask: .hash))] tlsConn.send (to device) failed: \(String(describing: sendError), privacy: .public)")
                    }
                    if readsOn { self?.receiveFromUpstream(upstream: upstream, tlsConn: tlsConn) }
                })
            }
            if readsOn {
                if data?.isEmpty != false { self.receiveFromUpstream(upstream: upstream, tlsConn: tlsConn) }
            } else {
                self.logger.debug("[\(self.tag, privacy: .private(mask: .hash))] +\(self.elapsedMs)ms upstream receive ended: isDone=\(isDone) error=\(String(describing: error), privacy: .public)")
                self.recordBridgeEnd(side: "Upstream TLS to \(self.dstIP):\(self.dstPort)", isDone: isDone, error: error, state: upstream.state)
                if error == nil && self.upstreamRespondedWithData && !self.sessionClosed {
                    // finalMessage alone puts nothing on the wire over TLS, so cancel() in its completion, which runs after every queued response send, emits close_notify and the loopback FIN.
                    self.setCloseReason(.upstreamEnded)
                    self.drainingToDevice = true
                    tlsConn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [weak self] sendError in
                        if sendError != nil { self?.close() } else { tlsConn.cancel() }
                    })
                    self.closeWhenIdle(for: 5)
                } else if self.upstreamRespondedWithData && !self.sessionClosed {
                    // The server's last bytes came before its error, so the device gets them first. No close_notify: the reply may be cut short.
                    self.closeWhenIdle(for: 0.5)
                } else {
                    self.close()
                }
            }
        }
    }
}

// MARK: - TLSInterceptor coordinator

final class TLSInterceptor {
    // Mirrors the check LeafCertCache.makeIdentity(for:) does before minting any
    // leaf cert: a CA key alone is not enough, since makeIdentity() throws
    // .caCertMissing without a matching CA cert too. PacketForwarder calls this
    // instead of KeychainStore.loadCAKey() != nil so "key pasted but no cert"
    // resolves to a clean not-configured/plain-relay state instead of turning
    // interception on and then failing every session's cert mint.
    static func hasCompleteCAIdentity() -> Bool {
        guard KeychainStore.loadCAKey() != nil else { return false }
        guard let caCert = KeychainStore.loadCACert(),
              X509CertBuilder.subjectName(fromCertificateDER: SecCertificateCopyData(caCert) as Data) != nil
        else { return false }
        return true
    }

    private var sessions: [SessionKey: TLSSession] = [:]
    /// Outlives the session of the same key until the device is done or a new connection takes the key.
    private var streams: [SessionKey: DeviceStream] = [:]
    private let budget: SendBudget
    private let timerQueue = DispatchQueue(label: "com.mDNSShark.tls-send", autoreleaseFrequency: .workItem)
    private let lock = NSLock()
    let certCache = LeafCertCache()
    private let onPacket: PacketHandler
    // Static because PacketForwarder replaces the interceptor when the plan lapses and returns within one capture.
    private static let lastSessionNumber = OSAllocatedUnfairLock<UInt64>(initialState: 0)

    init(budget: SendBudget, onPacket: @escaping PacketHandler) {
        self.budget = budget
        self.onPacket = onPacket
    }

    func openSession(key: SessionKey, srcIP: String, dstIP: String,
                     clientISN: UInt32, synWindow: UInt16, flow: NEPacketTunnelFlow,
                     events: TLSSessionEvents) {
        let number = Self.lastSessionNumber.withLock { $0 += 1; return $0 }
        let onPacket = self.onPacket
        let stream = DeviceStream(clientISN: clientISN, synWindow: synWindow, mss: PacketForwarder.advertisedMSS,
                                  budget: budget, queue: timerQueue) { packets in
            let built = packets.map {
                PacketForwarder.buildIPv4TCPPacket(
                    srcIP: dstIP, dstIP: srcIP, srcPort: key.dstPort, dstPort: key.srcPort,
                    seq: $0.seq, ack: $0.ack, flags: $0.flags, window: $0.window, payload: $0.payload,
                    options: $0.flags == 0x12 ? PacketForwarder.mssOption : Data()
                )
            }
            // Recorded before they are sent, so the device's answer can never be recorded first (#23).
            for packet in built { onPacket(packet, .inbound, true) }
            // A refused write is repaired by retransmission.
            flow.writePackets(built, withProtocols: built.map { _ in NSNumber(value: AF_INET) })
        }
        let session = TLSSession(
            sessionNumber: number, key: key, srcIP: srcIP, dstIP: dstIP, dstPort: key.dstPort,
            stream: stream, certCache: certCache, events: events
        )
        session.onClosed = { [weak self, weak session] in
            guard let self, let session else { return }
            self.lock.withLock {
                // The key may already belong to a newer connection.
                if self.sessions[key] === session { self.sessions[key] = nil }
            }
        }
        stream.onLost = { [weak self, weak session, weak stream] in
            session?.setCloseReason(.failed("The device stopped answering"))
            session?.close()
            guard let self, let stream else { return }
            self.forget(stream, key: key)
        }
        lock.withLock {
            sessions[key] = session
            streams[key] = stream
        }
        stream.sendSYNACK()
        session.start()
    }

    /// Takes a segment from the device. False when no intercepted connection owns `key`, or when this SYN starts a new one.
    func handle(_ segment: DeviceStream.Segment, for key: SessionKey) -> Bool {
        let (stream, session) = lock.withLock { (streams[key], sessions[key]) }
        guard let stream else { return false }
        let outcome = stream.receive(segment)
        guard outcome != .handled else { return true }
        if outcome == .deviceFinished {
            session?.deviceFinished()
            return true
        }
        session?.setCloseReason(.deviceClosed)
        session?.close()
        guard outcome == .replaced else { return true }
        forget(stream, key: key)
        return false
    }

    /// Called every minute. A finished stream stays that long to answer the device's own FIN.
    func forgetFinishedStreams() {
        lock.withLock { streams = streams.filter { !$0.value.isForgettable(after: 60) } }
    }

    private func forget(_ stream: DeviceStream, key: SessionKey) {
        lock.withLock { if streams[key] === stream { streams[key] = nil } }
    }

    func stop() {
        let (open, all) = lock.withLock {
            defer { sessions.removeAll(); streams.removeAll() }
            return (Array(sessions.values), Array(streams.values))
        }
        open.forEach { $0.setCloseReason(.tunnelStopped); $0.close() }
        all.forEach { $0.abort() }
        certCache.purge()
    }
}
