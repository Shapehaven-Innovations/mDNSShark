// PacketTunnel/PacketForwarder.swift
import Foundation
import NetworkExtension
import Network
import os

// Called for every packet in both directions.
// rawIP: complete IPv4 packet bytes
// direction: .outbound = device→internet, .inbound = internet→device
// isReconstructed: true for stream-proxied inbound TCP
typealias PacketHandler = (_ rawIP: Data, _ direction: PacketDirection, _ isReconstructed: Bool) -> Void

final class PacketForwarder {
    private let flow: NEPacketTunnelFlow
    /// Called before `flow.writePackets` at every send site: the device's answer is recorded on another thread, so sending first could put it ahead of the packet it answers (#23).
    private let onPacket: PacketHandler
    private var sessions: [SessionKey: ActiveSession] = [:]
    private let queue = DispatchQueue(label: "com.mDNSShark.forwarder", autoreleaseFrequency: .workItem)
    private var cleanupTimer: DispatchSourceTimer?
    private var running = false
    private var tlsInterceptor: TLSInterceptor?
    private var dnsCache: [String: String] = [:]   // [destIP: hostname] from observed DNS responses
    private let tlsEvents: TLSSessionEvents?
    /// The LAN subnet routed into the tunnel, nil when LAN capture is off.
    private let lanRoute: LANIPv4Route?
    private let sendBudget = SendBudget()
    // Dropped without an answer: the device's next SYN or datagram, if there is one, gets a fresh connection.
    private var unansweredTCP = UnansweredQueue<SessionKey>(limit: 300, timeout: 3)
    private var unansweredUDP = UnansweredQueue<SessionKey>(limit: 100, timeout: 10)
    private var unansweredCheckPending = false

    /// Measures per-flow relay latency (session open → first reply) without
    /// the cost or Console-attachment requirement of `os.Logger`: signposts
    /// are near-zero-cost when nothing is recording and, unlike `.debug`
    /// log lines, can be captured for later analysis via `log collect`
    /// (once `Signpost-Persisted` is set for this subsystem). Exists to
    /// answer a specific open question (todo.md item 5): does relaying LAN
    /// scan-probe traffic through this NWConnection-per-flow path add
    /// enough latency to break the device scanner's short probe timeouts.
    private let signposter = OSSignposter(subsystem: "com.mDNSShark.PacketTunnel", category: "relay")

    /// Diagnostic logging for the HTTPS-hang investigation (todo.md item 1).
    /// Lives here rather than in TLSSession because this is the only place
    /// that sees the device's *non-payload* TCP packets on an intercepted
    /// flow: the empty ACK that completes the handshake, SYN retransmits,
    /// RST/FIN. `TLSSession.receive` never sees those (it only receives
    /// payload bytes). Same subsystem as the signposter and TLSSession so a
    /// single Console filter shows everything. Also used by the plain-relay
    /// TCP path below for the same class of diagnostics.
    private let logger = Logger(subsystem: "com.mDNSShark.PacketTunnel", category: "forwarder")

    // MSS advertised in the plain-relay path's synthetic SYN-ACK, and the
    // ceiling used to chunk any real-destination reply before it goes back
    // to the device. Same value and same reasoning as
    // TLSSession.advertisedMSS in TLSInterceptor.swift: without it the
    // device's kernel falls back to a 512-byte default, and a single
    // oversized synthetic segment silently violates both the MSS we
    // advertised and the tunnel's MTU (the device's kernel just never acks
    // it).
    private static let advertisedMSS = 1460
    private static let mssOption = Data([0x02, 0x04, 0x05, 0xB4])

    init(flow: NEPacketTunnelFlow,
         lanRoute: LANIPv4Route? = nil,
         tlsEvents: TLSSessionEvents? = nil,
         onPacket: @escaping PacketHandler) {
        self.flow = flow
        self.lanRoute = lanRoute
        self.tlsEvents = tlsEvents
        self.onPacket = onPacket
    }

    func start() {
        running = true
        if SharedSettings.tlsInspectionEnabled && !SharedSettings.tlsAccessGranted {
            SharedSettings.tlsInterceptorLastError = "TLS inspection is off - subscribe in Settings"
            logger.debug("forwarder start: TLS inspection enabled but no active subscription; 443 flows take the plain relay path")
        } else if SharedSettings.tlsInspectionEnabled && TLSInterceptor.hasCompleteCAIdentity() {
            tlsInterceptor = TLSInterceptor(onPacket: onPacket)
            logger.debug("forwarder start: TLSInterceptor active: 443 SYNs will be intercepted")
        } else if SharedSettings.tlsInspectionEnabled {
            SharedSettings.tlsInterceptorLastError = "TLS inspection is off - CA key/cert not found in keychain"
            logger.debug("forwarder start: TLS inspection enabled but no complete CA key+cert pair in keychain (extension process); plain relay path")
        } else {
            logger.debug("forwarder start: TLS inspection disabled; plain relay path for everything")
        }
        scheduleCleanup()
    }

    func stop() {
        running = false
        cleanupTimer?.cancel()
        tlsInterceptor?.stop()
        tlsInterceptor = nil
        queue.sync {
            // Close out any still-open relay-latency signposts before
            // discarding the sessions. Without this, a flow that hadn't
            // been answered yet when capture stopped would leave its
            // interval open forever instead of recording "no reply",
            // exactly the case this instrumentation exists to catch.
            sessions.values.forEach { endSignpostIfNoReply($0); $0.endSending(); $0.connection.cancel() }
            sessions.removeAll()
        }
    }

    // Called by PacketTunnelProvider for each batch from packetFlow.readPackets
    func handleOutbound(_ packets: [Data], protocols: [NSNumber]) {
        for (i, data) in packets.enumerated() {
            guard protocols[i].int32Value == 2 /* AF_INET */ else { continue }
            onPacket(data, .outbound, false)
            route(data)
        }
    }

    // MARK: - Routing

    private func route(_ ipPacket: Data) {
        let bytes = [UInt8](ipPacket)
        guard bytes.count >= 20 else { return }
        let proto = bytes[9]
        switch proto {
        case 17: forwardUDP(ipPacket, bytes: bytes)
        case 6:  forwardTCP(ipPacket, bytes: bytes)
        default: break  // ICMP and others: no forwarding, outbound-only logging
        }
    }

    // MARK: - UDP

    private func forwardUDP(_ ipPacket: Data, bytes: [UInt8]) {
        guard bytes.count >= 28 else { return }  // 20 IP + 8 UDP minimum
        let ihl      = Int(bytes[0] & 0x0F) * 4
        let srcIP    = "\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])"
        let dstIP    = "\(bytes[16]).\(bytes[17]).\(bytes[18]).\(bytes[19])"
        let srcPort  = UInt16(bytes[ihl]) << 8 | UInt16(bytes[ihl + 1])
        let dstPort  = UInt16(bytes[ihl + 2]) << 8 | UInt16(bytes[ihl + 3])
        let payload  = ipPacket.subdata(in: (ihl + 8)..<ipPacket.count)
        let key      = SessionKey(srcPort: srcPort, dstIP: dstIP, dstPort: dstPort, proto: 17)

        queue.async { [weak self] in
            guard let self, self.running else { return }

            // QUIC/HTTP-3 runs over UDP:443 by convention and is plain UDP
            // to this relay; TLSInterceptor never sees it. Whenever a
            // client can use it, it races against our TLS-intercepted TCP
            // path and wins almost every time (QUIC needs no synthetic
            // handshake, no local listener/bridge, no separate upstream TLS
            // negotiation), so TLS Inspection silently inspects nothing for
            // QUIC-capable destinations. Confirmed on-device:
            // accounts.google.com's TCP+TLS attempt got cancelled ~115ms
            // after its ClientHello, right as a parallel QUIC connection to
            // the same IP finished its own handshake. Dropping UDP:443
            // outright (silently, no ICMP/rejection) while interception
            // can actually happen forces the QUIC-to-TCP fallback every
            // real HTTP/3 client already implements for exactly this
            // "middlebox silently drops UDP" case; the same technique real
            // TLS-inspecting proxies use. Gated on tlsInterceptor being
            // non-nil (checked here, same as forwardTCP, since it's only
            // mutated on this queue), not just the settings toggle, so this
            // never fires unless interception can actually happen. Also
            // consults the same per-host bypass list dstPort443Intercepted
            // checks for TCP:443: a bypass-listed host that also speaks
            // QUIC on UDP:443 (no TCP fallback, e.g. VoIP, VPN-over-443,
            // some games) was otherwise silently dropped here even though
            // its TCP:443 traffic would correctly pass through unintercepted.
            if dstPort == 443, self.tlsInterceptor != nil, !self.isHostBypassed(dstIP: key.dstIP) { return }

            let session = self.sessions[key] ?? self.createUDPSession(key: key, srcIP: srcIP, srcPort: srcPort)
            session.lastActivity = Date()
            if !session.firstReplyRecorded { self.noteUnanswered(key) }
            session.connection.send(content: payload, completion: .idempotent)
        }
    }

    private func createUDPSession(key: SessionKey, srcIP: String, srcPort: UInt16) -> ActiveSession {
        let conn = NWConnection(
            host: NWEndpoint.Host(key.dstIP),
            port: NWEndpoint.Port(rawValue: key.dstPort)!,
            using: .udp
        )
        let session = ActiveSession(connection: conn, srcIP: srcIP, srcPort: srcPort)
        session.relaySignpostState = signposter.beginInterval(
            "relayFlow", id: signposter.makeSignpostID(),
            "UDP \(key.dstIP, privacy: .private):\(key.dstPort)"
        )
        sessions[key] = session

        conn.stateUpdateHandler = { [weak self, weak session] state in
            if case .failed = state {
                self?.queue.async {
                    guard let self, let session else { return }
                    self.removeSessionIfCurrent(key: key, session: session)
                }
            }
        }

        receiveUDP(conn: conn, key: key, srcIP: srcIP, srcPort: srcPort)
        conn.start(queue: queue)
        return session
    }

    private func receiveUDP(conn: NWConnection, key: SessionKey, srcIP: String, srcPort: UInt16) {
        conn.receiveMessage { [weak self] content, _, _, error in
            guard let self, self.running, let payload = content, !payload.isEmpty else { return }
            let responsePacket = self.buildIPv4UDPPacket(
                srcIP: key.dstIP, dstIP: srcIP,
                srcPort: key.dstPort, dstPort: srcPort,
                payload: payload
            )
            self.onPacket(responsePacket, .inbound, false)
            self.flow.writePackets([responsePacket], withProtocols: [NSNumber(value: AF_INET)])
            // Cache IP→hostname mappings from DNS responses for TLS bypass list
            if key.dstPort == 53 || key.srcPort == 53 {
                self.cacheDNSResponse(payload)
            }
            self.queue.async {
                guard let session = self.sessions[key] else { return }
                session.lastActivity = Date()
                self.unansweredUDP.remove(key)
                if !session.firstReplyRecorded, let state = session.relaySignpostState {
                    session.firstReplyRecorded = true
                    self.signposter.endInterval("relayFlow", state)
                }
            }
            // recurse to keep receiving
            self.receiveUDP(conn: conn, key: key, srcIP: srcIP, srcPort: srcPort)
        }
    }

    // MARK: - TCP

    private func forwardTCP(_ ipPacket: Data, bytes: [UInt8]) {
        let ihl     = Int(bytes[0] & 0x0F) * 4
        guard ihl >= 20, bytes.count >= ihl + 20 else { return }  // IP header + 20 TCP minimum
        let srcIP   = "\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])"
        let dstIP   = "\(bytes[16]).\(bytes[17]).\(bytes[18]).\(bytes[19])"
        let srcPort = UInt16(bytes[ihl])     << 8 | UInt16(bytes[ihl + 1])
        let dstPort = UInt16(bytes[ihl + 2]) << 8 | UInt16(bytes[ihl + 3])
        let tcpFlags = bytes[ihl + 13]
        let dataOffset = Int(bytes[ihl + 12] >> 4) * 4
        let payloadStart = ihl + dataOffset
        let key = SessionKey(srcPort: srcPort, dstIP: dstIP, dstPort: dstPort, proto: 6)
        let tcpSeq = UInt32(bytes[ihl+4]) << 24 | UInt32(bytes[ihl+5]) << 16
                   | UInt32(bytes[ihl+6]) << 8  | UInt32(bytes[ihl+7])
        let tcpAck = UInt32(bytes[ihl+8]) << 24 | UInt32(bytes[ihl+9]) << 16
                   | UInt32(bytes[ihl+10]) << 8 | UInt32(bytes[ihl+11])
        let tcpWindow = UInt16(bytes[ihl+14]) << 8 | UInt16(bytes[ihl+15])

        let payload = payloadStart < ipPacket.count
            ? ipPacket.subdata(in: payloadStart..<ipPacket.count)
            : Data()

        queue.async { [weak self] in
            guard let self, self.running else { return }

            let isFIN = tcpFlags & 0x01 != 0
            let isSYN = tcpFlags & 0x02 != 0
            let isRST = tcpFlags & 0x04 != 0
            let isACK = tcpFlags & 0x10 != 0

            // If this session is owned by TLSInterceptor, deliver data there.
            if let interceptor = self.tlsInterceptor, interceptor.hasSession(for: key) {
                let flowTag = "\(srcIP):\(srcPort)→\(dstIP):\(dstPort)"
                if isFIN || isRST {
                    // Darwin's TCP stack routinely coalesces a final write
                    // with the FIN into one segment (write-then-close), so
                    // this branch being checked ahead of the payload one
                    // below must not just drop that payload: it's often the
                    // last chunk of a request/response. And the FIN's own
                    // sequence number in that case is tcpSeq + payload.count,
                    // not tcpSeq itself (the FIN consumes the sequence slot
                    // right after the data, same as a bare FIN consumes the
                    // slot it's sent at). Passing bare tcpSeq here acked one
                    // segment short of what the device's kernel expects,
                    // reproducing the same "device retransmits its FIN
                    // forever" bug deviceFINSeq was added to fix, just for
                    // the coalesced case instead of the bare-FIN one.
                    if !payload.isEmpty {
                        interceptor.deliver(payload, seq: tcpSeq, for: key)
                    }
                    let finSeq = tcpSeq &+ UInt32(payload.count)
                    // deliver() above only advances the session's real
                    // clientSeq when the (possibly coalesced) payload landed
                    // in-window; a reordered/retransmitted FIN+data segment
                    // can arrive with a seq TLSSession.receive rejects, in
                    // which case clientSeq is still short of finSeq here.
                    // Passing finSeq to closeSession's deviceFINSeq anyway
                    // would bump the ack straight past whatever gap caused
                    // the rejection, silently truncating the stream with no
                    // retransmit ever requested. Checking the session's own
                    // clientSeq (not just assuming acceptance from tcpSeq)
                    // catches that; a bare FIN degenerates to the same check
                    // (payload empty: finSeq == tcpSeq).
                    let finSeqActuallyReached = isFIN
                        && interceptor.clientSeq(for: key) == finSeq
                    // RST right after our SYN-ACK = the device's TCP stack
                    // received the SYN-ACK (so checksums passed) but rejected
                    // it (bad ack number, or no listening socket anymore).
                    // RST/FIN minutes later = the device's own timer gave up.
                    self.logger.debug("[\(flowTag, privacy: .private(mask: .hash))] device sent \(isRST ? "RST" : "FIN", privacy: .public) flags=0x\(String(tcpFlags, radix: 16), privacy: .public) seq=\(tcpSeq) ack=\(tcpAck) payload=\(payload.count); closing intercept session")
                    interceptor.closeSession(for: key, deviceFINSeq: finSeqActuallyReached ? finSeq : nil)
                } else if isSYN {
                    // A repeated SYN on a key that already has a session means
                    // the device never accepted our SYN-ACK and is retrying
                    // the handshake: the checksum (or something else in the
                    // synthetic packet) is still being rejected. Previously
                    // only logged, never retried, so a rejected SYN-ACK left
                    // the flow permanently wedged even after fixes (checksum,
                    // MSS) that would have made a retry succeed.
                    self.logger.debug("[\(flowTag, privacy: .private(mask: .hash))] device RETRANSMITTED SYN (isn=\(tcpSeq)); resending SYN-ACK")
                    interceptor.resendSYNACK(for: key)
                } else if !payload.isEmpty {
                    interceptor.deliver(payload, seq: tcpSeq, for: key)
                } else {
                    // Pure ACK. The first one is the handshake's third packet:
                    // direct proof the SYN-ACK was accepted even if Safari
                    // never sends a ClientHello. Later ones show how far the
                    // device has acknowledged our data (compare `ack` against
                    // the seq in TLSSession's "first write to device" line).
                    self.logger.debug("[\(flowTag, privacy: .private(mask: .hash))] device pure ACK flags=0x\(String(tcpFlags, radix: 16), privacy: .public) seq=\(tcpSeq) ack=\(tcpAck)")
                }
                return
            }

            // Plain relay path: a real client-side TCP session, driven by
            // ActiveSession's clientSeq/serverSeq (todo.md item 1). See
            // completeHandshake/closeTCPSession below for why the SYN-ACK
            // is deferred and how teardown mirrors TLSSession.close().
            if let session = self.sessions[key] {
                if session.torndown {
                    // Already closed; left in `sessions` briefly (reaped by
                    // the 60s idle sweep) instead of removed immediately, so
                    // the tail end of a close — the device's own closing
                    // ACK/FIN crossing on the wire — is silently absorbed
                    // instead of looking like an unknown session and
                    // drawing a spurious RST. Confirmed on-device: every
                    // clean plain-relay close ended with an extra RST/RST
                    // pair after an otherwise normal FIN/FIN/ACK exchange
                    // before this fix. Only a genuinely new SYN (a
                    // different ISN — e.g. a scanner restarting a probe on
                    // the same ephemeral source port before the old entry
                    // ages out) starts a fresh session here.
                    if isSYN, tcpSeq != session.clientISN {
                        self.removeSessionIfCurrent(key: key, session: session)
                        if self.dstPort443Intercepted(key: key, srcIP: srcIP, bytes: bytes, ipPacket: ipPacket) { return }
                        self.createTCPSession(key: key, srcIP: srcIP, srcPort: srcPort, clientISN: tcpSeq, synWindow: tcpWindow)
                        return
                    }
                    // A relay-initiated close (real destination EOF, sent
                    // our own FIN) leaves this session torndown while the
                    // device may still be mid-close on its own side — its
                    // closing FIN (or a last data segment) can legitimately
                    // arrive after our teardown ran, same as the
                    // simultaneous-close case `closeTCPSession`'s
                    // `deviceFINSeq` parameter already handles when it
                    // arrives *before* teardown. Absorbing it here with no
                    // ack (as an RST-closed session correctly does — the
                    // device already got a definitive answer) instead left
                    // the device's kernel retransmitting its FIN for ~15-18s
                    // before giving up, the exact failure
                    // `TLSSession.close(deviceFINSeq:)` in
                    // TLSInterceptor.swift was built to avoid. The
                    // underlying relay connection is already cancelled, so
                    // this ack is pure protocol courtesy, not data
                    // delivery — there's nothing left to forward it to.
                    if isRST {
                        session.closedGracefully = false
                        session.endSending()
                        session.connection.cancel()
                        return
                    }
                    if isACK {
                        self.takeDeviceAck(session: session, key: key, ack: tcpAck, window: tcpWindow,
                                           isPure: payload.isEmpty && !isFIN)
                    }
                    guard session.closedGracefully, self.sessions[key] === session else { return }
                    let consumed = UInt32(payload.count) &+ (isFIN ? 1 : 0)
                    // An ACK for our remaining data consumes nothing and needs no answer.
                    if isACK, consumed == 0, tcpSeq == session.clientSeq { return }
                    if tcpSeq == session.clientSeq {
                        session.clientSeq = session.clientSeq &+ consumed
                    }
                    // Microsecond repeats are answered once (#36). A real
                    // retransmit is answered again, so a lost ACK recovers.
                    guard session.teardownAcks.shouldAck(
                        seq: tcpSeq, consumed: consumed, now: ProcessInfo.processInfo.systemUptime
                    ) else { return }
                    self.sendControlPacket(session: session, key: key, srcIP: srcIP, srcPort: srcPort, flags: 0x10)
                    return
                }

                session.lastActivity = Date()

                if isRST {
                    self.closeTCPSession(session, key: key, srcIP: srcIP, srcPort: srcPort, notifyDevice: false)
                    return
                }

                if isSYN {
                    if tcpSeq != session.clientISN {
                        // A new logical connection reusing this session's
                        // 4-tuple before it was cleaned up — not a
                        // retransmit of the existing one, since its ISN
                        // doesn't match. Tear the stale session down (RST
                        // if the device had already been told it was open)
                        // and start fresh instead of resending a stale
                        // SYN-ACK for a connection the device never asked
                        // for.
                        self.closeTCPSession(session, key: key, srcIP: srcIP, srcPort: srcPort,
                                              sendReset: session.handshakeCompleted, replaced: true)
                        if self.dstPort443Intercepted(key: key, srcIP: srcIP, bytes: bytes, ipPacket: ipPacket) { return }
                        self.createTCPSession(key: key, srcIP: srcIP, srcPort: srcPort, clientISN: tcpSeq, synWindow: tcpWindow)
                        return
                    }
                    // Device retransmitted its SYN. If our own SYN-ACK
                    // already went out, resend that exact one (a different
                    // seq on retry is itself a protocol violation the
                    // device's kernel would reject). If the relay's own
                    // NWConnection to the real destination hasn't reached
                    // .ready yet, do nothing: sending a SYN-ACK now, before
                    // we know the real destination is reachable, is exactly
                    // the phantom-open bug this design avoids.
                    // completeHandshake sends the real SYN-ACK once .ready
                    // actually happens.
                    if session.handshakeCompleted, let synAckSeq = session.synAckSeq {
                        self.logger.debug("[\(srcIP, privacy: .private(mask: .hash)):\(srcPort)→\(dstIP, privacy: .private(mask: .hash)):\(dstPort)] device RETRANSMITTED SYN; resending SYN-ACK")
                        self.sendSYNACK(session: session, key: key, srcIP: srcIP, srcPort: srcPort,
                                         seq: synAckSeq, ack: session.clientSeq)
                    } else {
                        self.noteUnanswered(key)
                    }
                    return
                }

                // The device shouldn't send data/FIN before our SYN-ACK
                // (it's still waiting on the handshake); drop rather than
                // acting on sequence numbers that aren't set up yet.
                guard session.handshakeCompleted else { return }

                if isACK {
                    self.takeDeviceAck(session: session, key: key, ack: tcpAck, window: tcpWindow,
                                       isPure: payload.isEmpty && !isFIN)
                    guard self.sessions[key] === session else { return }
                }

                if isFIN {
                    self.handleDeviceFIN(session: session, key: key, srcIP: srcIP, srcPort: srcPort,
                                          tcpSeq: tcpSeq, payload: payload)
                } else if !payload.isEmpty {
                    self.handleDeviceData(session: session, key: key, srcIP: srcIP, srcPort: srcPort,
                                           tcpSeq: tcpSeq, payload: payload)
                }
                return
            }

            // No session for this key.
            if isRST { return }  // never reset a reset

            if isSYN {
                if self.dstPort443Intercepted(key: key, srcIP: srcIP, bytes: bytes, ipPacket: ipPacket) {
                    return
                }
                self.createTCPSession(key: key, srcIP: srcIP, srcPort: srcPort, clientISN: tcpSeq, synWindow: tcpWindow)
                return
            }

            // Any other packet (data, FIN, or a pure ACK) on an unknown or
            // already-closed session: previously silently dropped, leaving
            // the device to retry until its own timeout gave up. RFC 9293
            // §3.10.7.1's reset-generation rule gives a definitive answer
            // instead: if the incoming segment carries ACK, RST's seq is
            // that ack value with no ACK of our own; otherwise RST is sent
            // as seq=0, ack=(their seq + however many sequence numbers
            // their segment consumed), with ACK set.
            let consumed = UInt32(payload.count) &+ (isFIN ? 1 : 0)
            self.sendRFC793Reset(key: key, srcIP: srcIP, srcPort: srcPort,
                                  incomingSeq: tcpSeq, incomingAck: tcpAck,
                                  incomingHasACK: isACK, consumed: consumed)
        }
    }

    /// IP-level bypass: true if we've seen `dstIP` resolve to a hostname on
    /// the TLS bypass list. Shared by the TCP:443 intercept decision
    /// (`dstPort443Intercepted`) and the UDP:443/QUIC drop check in
    /// `forwardUDP`, so a bypass-listed host is never intercepted on one
    /// protocol and silently dropped on the other.
    private func isHostBypassed(dstIP: String) -> Bool {
        guard let hostname = dnsCache[dstIP] else { return false }
        return SharedSettings.tlsBypassList.contains(where: {
            let d = $0.lowercased()
            return hostname == d || hostname.hasSuffix("." + d)
        })
    }

    private func dstPort443Intercepted(key: SessionKey, srcIP: String,
                                        bytes: [UInt8], ipPacket: Data) -> Bool {
        guard key.dstPort == 443, let interceptor = tlsInterceptor else { return false }
        if isHostBypassed(dstIP: key.dstIP) {
            logger.debug("[\(srcIP, privacy: .private(mask: .hash)):\(key.srcPort)→\(key.dstIP, privacy: .private(mask: .hash)):443] not intercepting: dnsCache says \(self.dnsCache[key.dstIP] ?? "?", privacy: .private(mask: .hash)) is bypassed")
            return false
        }
        // Extract client ISN from the SYN packet (sequence number field in TCP header)
        let ihl = Int(bytes[0] & 0x0F) * 4
        let clientISN = UInt32(bytes[ihl+4]) << 24 | UInt32(bytes[ihl+5]) << 16
                      | UInt32(bytes[ihl+6]) << 8  | UInt32(bytes[ihl+7])
        logger.debug("[\(srcIP, privacy: .private(mask: .hash)):\(key.srcPort)→\(key.dstIP, privacy: .private(mask: .hash)):443] intercepting SYN isn=\(clientISN) dnsCache=\(self.dnsCache[key.dstIP] ?? "<no DNS seen for this IP>", privacy: .private(mask: .hash))")
        interceptor.openSession(
            key: key, srcIP: srcIP, dstIP: key.dstIP,
            clientISN: clientISN, flow: flow,
            events: tlsEvents ?? TLSSessionEvents(decrypted: { _, _, _, _ in }, closed: { _, _, _ in })
        )
        return true
    }

    private func createTCPSession(key: SessionKey, srcIP: String, srcPort: UInt16, clientISN: UInt32,
                                  synWindow: UInt16) {
        let conn = NWConnection(
            host: NWEndpoint.Host(key.dstIP),
            port: NWEndpoint.Port(rawValue: key.dstPort)!,
            using: .tcp
        )
        let session = ActiveSession(connection: conn, srcIP: srcIP, srcPort: srcPort)
        session.clientISN = clientISN
        session.synWindow = synWindow
        session.relaySignpostState = signposter.beginInterval(
            "relayFlow", id: signposter.makeSignpostID(),
            "TCP \(key.dstIP, privacy: .private):\(key.dstPort)"
        )
        sessions[key] = session
        noteUnanswered(key)

        conn.stateUpdateHandler = { [weak self, weak session] state in
            guard let self, let session else { return }
            switch state {
            case .ready:
                self.completeHandshake(session: session, key: key, srcIP: srcIP, srcPort: srcPort)
            case .failed(let error), .waiting(let error):
                // LAN connection-refused arrives as .waiting on
                // Network.framework, not .failed; either one means this
                // attempt is over, so close now and let closeTCPSession decide
                // whether the device is told with an RST.
                guard self.sessions[key] === session else { return }
                self.logger.debug("[\(srcIP, privacy: .private(mask: .hash)):\(srcPort)→\(key.dstIP, privacy: .private(mask: .hash)):\(key.dstPort)] relay connection \(String(describing: state), privacy: .public); closing")
                self.closeTCPSession(session, key: key, srcIP: srcIP, srcPort: srcPort, sendReset: true, relayError: error)
            case .cancelled:
                // Defensive: NWConnection.cancelled should only ever follow
                // one of our own connection.cancel() calls, already routed
                // through closeTCPSession elsewhere (a no-op here then,
                // since torndown is already true by the time this fires).
                // But if the OS ever cancels the connection directly
                // without going through .failed/.waiting first, this is the
                // only place left to notice and clean the entry up, rather
                // than leaking it until the 60s idle sweep.
                guard self.sessions[key] === session else { return }
                self.closeTCPSession(session, key: key, srcIP: srcIP, srcPort: srcPort, sendReset: true)
            default: break
            }
        }

        receiveTCP(conn: conn, key: key, srcIP: srcIP, srcPort: srcPort, session: session)
        conn.start(queue: queue)
    }

    /// Sends the device's real SYN-ACK once (and only once) the relay's own
    /// `NWConnection` to the real destination reaches `.ready`. This is the
    /// deferred-handshake design the fable review required: `TLSSession`'s
    /// device is always our own MITM listener (always ready), but here the
    /// "device" the SYN-ACK vouches for is the real destination on the LAN
    /// or internet. Sending it before `.ready` would turn every
    /// filtered/dropped port into a phantom "open" result instead of
    /// today's "nothing shows" — worse, not better.
    private func completeHandshake(session: ActiveSession, key: SessionKey, srcIP: String, srcPort: UInt16) {
        guard sessions[key] === session, !session.handshakeCompleted, !session.torndown else { return }
        session.handshakeCompleted = true
        unansweredTCP.remove(key)
        let seq = session.serverSeq
        session.synAckSeq = seq
        session.clientSeq = session.clientISN &+ 1
        session.sendWindow = TCPSendWindow(initialSeq: seq &+ 1,   // SYN consumes one sequence number
                                           peerWindow: session.synWindow, mss: Self.advertisedMSS, budget: sendBudget)
        sendSYNACK(session: session, key: key, srcIP: srcIP, srcPort: srcPort, seq: seq, ack: session.clientSeq)
    }

    private func sendSYNACK(session: ActiveSession, key: SessionKey, srcIP: String, srcPort: UInt16,
                             seq: UInt32, ack: UInt32) {
        let packet = buildIPv4TCPPacket(
            srcIP: key.dstIP, dstIP: srcIP,
            srcPort: key.dstPort, dstPort: srcPort,
            seq: seq, ack: ack, flags: 0x12, payload: Data(),
            options: Self.mssOption
        )
        send([packet], for: session)
        logger.debug("[\(srcIP, privacy: .private(mask: .hash)):\(srcPort)→\(key.dstIP, privacy: .private(mask: .hash)):\(key.dstPort)] sendSYNACK seq=\(seq) ack=\(ack) mss=1460")
    }

    /// A control packet (pure ACK, FIN+ACK, or RST) sent using the session's
    /// live seq/ack state — only valid once `handshakeCompleted`. Mirrors
    /// the ack packets `TLSSession.receive`/`close` build in
    /// TLSInterceptor.swift.
    private func sendControlPacket(session: ActiveSession, key: SessionKey, srcIP: String, srcPort: UInt16,
                                    flags: UInt8) {
        let packet = buildIPv4TCPPacket(
            srcIP: key.dstIP, dstIP: srcIP,
            srcPort: key.dstPort, dstPort: srcPort,
            seq: session.serverSeq, ack: session.clientSeq,
            flags: flags, window: session.upstream.advertise()
        )
        send([packet], for: session)
    }

    /// Records, then writes. A refused write is repaired by retransmission, so it is logged once per session.
    private func send(_ packets: [Data], for session: ActiveSession) {
        for packet in packets { onPacket(packet, .inbound, true) }
        let written = flow.writePackets(packets, withProtocols: packets.map { _ in NSNumber(value: AF_INET) })
        if !written, !session.writeFailureLogged {
            session.writeFailureLogged = true
            logger.error("writePackets returned false")
        }
    }

    /// RFC 9293 §3.10.7.1 reset generation for a segment that has no
    /// matching session at all (never existed, or already torn down) and
    /// for a pre-handshake connection failure (no SYN-ACK was ever sent, so
    /// there's no real seq/ack state to reply from — just the device's
    /// original SYN to react to).
    private func sendRFC793Reset(key: SessionKey, srcIP: String, srcPort: UInt16,
                                  incomingSeq: UInt32, incomingAck: UInt32 = 0,
                                  incomingHasACK: Bool, consumed: UInt32) {
        let seq: UInt32
        let ack: UInt32
        let flags: UInt8
        if incomingHasACK {
            seq = incomingAck
            ack = 0
            flags = 0x04                 // RST
        } else {
            seq = 0
            ack = incomingSeq &+ consumed
            flags = 0x04 | 0x10          // RST + ACK
        }
        let packet = buildIPv4TCPPacket(
            srcIP: key.dstIP, dstIP: srcIP,
            srcPort: key.dstPort, dstPort: srcPort,
            seq: seq, ack: ack, flags: flags, payload: Data()
        )
        onPacket(packet, .inbound, true)
        flow.writePackets([packet], withProtocols: [NSNumber(value: AF_INET)])
    }

    /// Retransmission/reorder dedup on the device's own sequence numbers,
    /// mirroring `TLSSession.receive` in TLSInterceptor.swift: a segment
    /// whose `seq` doesn't match the expected `clientSeq` is a retransmit or
    /// a gap and is dropped rather than blindly appended (accepting it would
    /// desync our ack from what the device actually sent). Every call still
    /// acks: an in-window segment gets its bytes acked; an out-of-window one
    /// gets a duplicate ack of the unchanged `clientSeq`, telling the device
    /// what to (re)send. Bytes beyond the upstream send limit are refused the
    /// same way: not acked, so the device keeps them.
    private func handleDeviceData(session: ActiveSession, key: SessionKey, srcIP: String, srcPort: UInt16,
                                   tcpSeq: UInt32, payload: Data) {
        let expected = session.clientSeq
        let inWindow = tcpSeq == expected
        if inWindow {
            if session.upstream.accepts(payload.count) {
                session.clientSeq = session.clientSeq &+ UInt32(truncatingIfNeeded: payload.count)
                sendUpstream(payload, session: session, key: key)
            }
        } else {
            // UInt32 wrapping arithmetic throughout, deliberately not
            // Int32(bitPattern:): a diff that wraps to exactly 0x8000_0000
            // (a 2^31 gap) bit-patterns to Int32.min, and negating that
            // traps — a single malformed/injected segment could crash the
            // whole extension. Diffs below 0x8000_0000 mean tcpSeq is
            // behind expected (a retransmit); at or above means it's ahead
            // (a gap), with the exact boundary an arbitrary but harmless
            // tie-break, same as the old `delta > 0` check made.
            let diff = expected &- tcpSeq
            let isRetransmit = diff != 0 && diff < 0x8000_0000
            let magnitude = isRetransmit ? diff : (UInt32(0) &- diff)
            let label = isRetransmit ? "retransmit, \(magnitude) bytes behind" : "gap, \(magnitude) bytes ahead"
            logger.debug("[\(srcIP, privacy: .private(mask: .hash)):\(srcPort)→\(key.dstIP, privacy: .private(mask: .hash)):\(key.dstPort)] DROP (\(label, privacy: .public)) seq=\(tcpSeq) expected=\(expected) len=\(payload.count)")
        }
        sendControlPacket(session: session, key: key, srcIP: srcIP, srcPort: srcPort, flags: 0x10)
    }

    /// A send error is left to the receive and state handlers, which report the same failure: closing here
    /// could overtake a reply the server sent before it stopped reading.
    private func sendUpstream(_ payload: Data, session: ActiveSession, key: SessionKey) {
        let count = payload.count
        session.upstream.began(count)
        // Runs on `queue`, the connection's own queue.
        session.connection.send(content: payload, completion: .contentProcessed { [weak self, weak session] _ in
            guard let self, let session else { return }
            let windowReopened = session.upstream.finished(count)
            session.lastActivity = Date()   // a slow upload is not idle
            if session.torndown {
                if session.cancelWhenSent, session.upstream.unfinished == 0 { session.connection.cancel() }
            } else if windowReopened, self.running, self.sessions[key] === session {
                self.sendControlPacket(session: session, key: key, srcIP: session.srcIP, srcPort: session.srcPort, flags: 0x10)
            }
        })
    }

    /// A reply to the device's own FIN — previously it got nothing at all,
    /// which is the real cause of the old 60s-idle-sweep-then-hang scan
    /// symptom. `tcpSeq`/`payload` here may be a FIN coalesced with a final
    /// write (Darwin's TCP stack routinely does write-then-close as one
    /// segment), so any payload is delivered first, same as the
    /// TLSInterceptor path handles it, before computing the FIN's own
    /// sequence number (`tcpSeq + payload.count`: the FIN consumes the slot
    /// right after the data).
    private func handleDeviceFIN(session: ActiveSession, key: SessionKey, srcIP: String, srcPort: UInt16,
                                  tcpSeq: UInt32, payload: Data) {
        let finSeq = tcpSeq &+ UInt32(payload.count)
        if !payload.isEmpty {
            handleDeviceData(session: session, key: key, srcIP: srcIP, srcPort: srcPort,
                              tcpSeq: tcpSeq, payload: payload)
        }
        // handleDeviceData only advances clientSeq when the (possibly
        // coalesced) payload was in-window; if it wasn't, clientSeq is
        // still short of finSeq here. Closing anyway would have
        // closeTCPSession's deviceFINSeq bump ack straight past whatever
        // gap caused the drop, silently truncating the stream with no
        // retransmit ever requested. Same check covers a bare out-of-window
        // FIN too (payload empty: finSeq == tcpSeq, so this is just
        // tcpSeq == session.clientSeq).
        guard session.clientSeq == finSeq else {
            if payload.isEmpty {
                // handleDeviceData already sent a duplicate ack above when
                // there was a payload; a bare FIN needs its own.
                sendControlPacket(session: session, key: key, srcIP: srcIP, srcPort: srcPort, flags: 0x10)
            }
            return
        }
        closeTCPSession(session, key: key, srcIP: srcIP, srcPort: srcPort, deviceFINSeq: finSeq)
    }

    /// Single teardown choke point for the plain-relay TCP path, mirroring
    /// `TLSSession.close(deviceFINSeq:)` in TLSInterceptor.swift: reachable
    /// from the device's own FIN/RST, the relay connection's natural EOF,
    /// and the relay connection failing before or after the handshake.
    /// `deviceFINSeq` handles the simultaneous-close case the same way
    /// TLSSession does — our own close (e.g. the real destination finishing
    /// its response) can land at essentially the same moment the device
    /// sends its own FIN, and that FIN's sequence number still needs to be
    /// acked even though this call's own final packet is unconditional.
    private func closeTCPSession(_ session: ActiveSession, key: SessionKey, srcIP: String, srcPort: UInt16,
                                 deviceFINSeq: UInt32? = nil, sendReset: Bool = false, notifyDevice: Bool = true,
                                 relayError: NWError? = nil, replaced: Bool = false) {
        guard sessions[key] === session, !session.torndown else { return }
        session.torndown = true
        unansweredTCP.remove(key)
        endSignpostIfNoReply(session)
        // Read before cancel(), which discards the path that says whether Local Network access was denied.
        let unsatisfiedReason = session.connection.currentPath?.unsatisfiedReason
        if !sendReset, notifyDevice, session.upstream.unfinished > 0 {
            // The device already has ACKs for these bytes. The idle sweep cancels if they never finish.
            session.cancelWhenSent = true
        } else {
            session.connection.cancel()
        }
        // Left in `sessions` (marked torndown) instead of removed
        // immediately, and lastActivity refreshed so the existing 60s idle
        // sweep reaps it: the device's own closing FIN/ACK for this same
        // exchange (a normal four-way close, or the simultaneous-close
        // case) routinely arrives right after our final packet below.
        // Removing the key now made that trailing packet look like an
        // unknown session to forwardTCP, which replied with an RFC 9293
        // reset — confirmed on-device: every clean plain-relay close in
        // pcap testing ended with a spurious extra RST/RST pair after an
        // otherwise normal FIN/FIN/ACK exchange, before this fix.
        session.lastActivity = Date()

        guard notifyDevice else {
            session.endSending()
            return
        }

        guard session.handshakeCompleted else {
            // No SYN-ACK was ever sent (the relay's own connection never
            // reached .ready): the device is still effectively SYN_SENT, so
            // reply with the RFC 9293 reset-generation form for a segment
            // with no ACK flag (seq=0, ack=their SYN's seq+1) instead of
            // leaving it to retransmit its SYN until it gives up on its own.

            // A LAN address that did not refuse stays silent, and the session is dropped so a retransmitted SYN gets a fresh attempt.
            guard ConnectionRefusal.relaySendsReset(to: key.dstIP, lanRoute: lanRoute, error: relayError,
                                                    unsatisfiedReason: unsatisfiedReason) else {
                sessions.removeValue(forKey: key)
                return
            }
            sendRFC793Reset(key: key, srcIP: srcIP, srcPort: srcPort,
                             incomingSeq: session.clientISN, incomingHasACK: false, consumed: 1)
            return
        }

        if let deviceFINSeq {
            // handleDeviceFIN only passes the FIN's number once everything before it has arrived.
            session.clientSeq = deviceFINSeq &+ 1
            sendControlPacket(session: session, key: key, srcIP: srcIP, srcPort: srcPort, flags: 0x10)
        }
        if sendReset, !replaced, let window = session.sendWindow, !window.isDrained {
            // The server sent these bytes before it reset, so the RST follows them. Until then the device's own data gets no answer.
            window.enqueueReset()
            pump(session, key: key)
        } else if sendReset {
            sendControlPacket(session: session, key: key, srcIP: srcIP, srcPort: srcPort, flags: 0x04)
            session.endSending()
        } else {
            // The FIN follows the last held byte, and the timer keeps both going until the device has them.
            session.closedGracefully = true
            session.sendWindow?.enqueueFIN()
            pump(session, key: key)
        }
    }

    // MARK: - Sending to the device

    private func takeDeviceAck(session: ActiveSession, key: SessionKey, ack: UInt32, window: UInt16, isPure: Bool) {
        guard let sendWindow = session.sendWindow else { return }
        sendWindow.acknowledge(ack: ack, window: window, isPure: isPure, now: ProcessInfo.processInfo.systemUptime)
        pump(session, key: key)
        guard session.receivePaused, !session.torndown, sendWindow.canAccept, sessions[key] === session else { return }
        session.receivePaused = false
        receiveTCP(conn: session.connection, key: key, srcIP: session.srcIP, srcPort: session.srcPort, session: session)
    }

    /// Sends whatever the window allows or the timeout demands, then sets the timer. Runs after every change to `sendWindow`.
    private func pump(_ session: ActiveSession, key: SessionKey) {
        guard let window = session.sendWindow else { return }
        let now = ProcessInfo.processInfo.systemUptime
        let segments = window.retransmissions(now: now) + window.segmentsToSend(now: now)
        if !segments.isEmpty {
            let advertised = session.upstream.advertise()
            send(segments.map {
                buildIPv4TCPPacket(
                    srcIP: key.dstIP, dstIP: session.srcIP,
                    srcPort: key.dstPort, dstPort: session.srcPort,
                    seq: $0.seq, ack: session.clientSeq,
                    flags: $0.fin ? 0x11 : 0x18, window: advertised, payload: $0.payload
                )
            }, for: session)
        }
        if window.mustReset {
            sendControlPacket(session: session, key: key, srcIP: session.srcIP, srcPort: session.srcPort, flags: 0x04)
            removeSessionIfCurrent(key: key, session: session)
        } else if let deadline = window.nextDeadline {
            setSendTimer(session, key: key, deadline: deadline, now: now)
        } else if session.torndown {
            // Everything arrived. The entry stays for the idle sweep, to answer the device's own FIN.
            session.endSending()
            session.lastActivity = Date()
        }
    }

    private func setSendTimer(_ session: ActiveSession, key: SessionKey, deadline: TimeInterval, now: TimeInterval) {
        guard session.sendDeadline.needsTimer(at: deadline) else { return }
        let timer: DispatchSourceTimer
        if let existing = session.sendTimer {
            timer = existing
        } else {
            timer = DispatchSource.makeTimerSource(queue: queue)
            timer.setEventHandler { [weak self, weak session] in
                guard let self, let session, self.running, self.sessions[key] === session else { return }
                session.sendDeadline.fired()
                self.pump(session, key: key)
            }
            session.sendTimer = timer
            timer.resume()
        }
        timer.schedule(deadline: .now() + max(deadline - now, 0.001), leeway: .milliseconds(20))
    }

    private func receiveTCP(conn: NWConnection, key: SessionKey,
                            srcIP: String, srcPort: UInt16, session: ActiveSession) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65535) { [weak self] content, _, isComplete, error in
            // !session.torndown matters now that closeTCPSession no longer
            // removes the session from `sessions` immediately (both run on
            // the same serial queue, so a receive completion already
            // dispatched right as teardown ran would otherwise still pass
            // this guard): without it, a data segment could be sent to the
            // device after our FIN, at the FIN's own sequence number, which
            // a real TCP stack answers with RST.
            // The exception is a session draining before its RST: a failed connection can still hand over its last read.
            guard let self, self.running, self.sessions[key] === session,
                  !session.torndown || session.sendWindow?.resetQueued == true else { return }
            if let payload = content, !payload.isEmpty, session.handshakeCompleted {
                self.writeToDevice(payload, session: session, key: key, srcIP: srcIP, srcPort: srcPort)
            }
            if !isComplete && error == nil {
                if session.sendWindow?.canAccept ?? true {
                    self.receiveTCP(conn: conn, key: key, srcIP: srcIP, srcPort: srcPort, session: session)
                } else {
                    // takeDeviceAck reads on once the device has caught up.
                    session.receivePaused = true
                }
            } else {
                // The real destination closed (or the connection errored).
                // Tell the device via a synthetic FIN (graceful) or RST
                // (error) instead of just dropping the session and leaving
                // the device to time out on its own — same reasoning as
                // TLSSession.close() being reached from every termination
                // path, not just the device-initiated one.
                self.closeTCPSession(session, key: key, srcIP: srcIP, srcPort: srcPort, sendReset: error != nil, relayError: error)
            }
        }
    }

    /// `TCPSendWindow` splits the reply into MSS-sized segments: a larger one violates the MSS in our SYN-ACK
    /// and the tunnel's MTU, and the device's kernel never acks it.
    private func writeToDevice(_ data: Data, session: ActiveSession, key: SessionKey, srcIP: String, srcPort: UInt16) {
        session.sendWindow?.enqueue(data)
        pump(session, key: key)
        session.lastActivity = Date()
        if !session.firstReplyRecorded, let state = session.relaySignpostState {
            session.firstReplyRecorded = true
            signposter.endInterval("relayFlow", state)
        }
    }

    // MARK: - Packet construction

    // Both builders below patch in real IPv4 header + UDP/TCP checksums,
    // previously left as 0x0000. TLSInterceptor.swift's synthetic packets had
    // the same defect and fixing it there is what got a real device to accept
    // a synthetic SYN-ACK at all; this plain relay path builds packets the
    // same way (raw bytes into flow.writePackets) and was fixed alongside it.
    // UDP's own checksum field is spec-allowed to be zero ("no checksum
    // computed", RFC 768) and this relay evidently still works for UDP
    // without it (DNS through it has been observed working), but the IPv4
    // header checksum has no such allowance, and a real checksum is never
    // wrong to send.
    private func buildIPv4UDPPacket(srcIP: String, dstIP: String,
                                     srcPort: UInt16, dstPort: UInt16,
                                     payload: Data) -> Data {
        let udpLen  = UInt16(8 + payload.count)
        let totalLen = UInt16(20 + udpLen)
        var p = Data(capacity: Int(totalLen))
        // IPv4 header
        p.append(0x45)                      // version=4, IHL=5 (20 bytes)
        p.append(0x00)                      // DSCP/ECN
        p.appendBE16(totalLen)
        p.appendBE16(0x0000)                // ID
        p.appendBE16(0x4000)                // Don't fragment
        p.append(64)                        // TTL
        p.append(17)                        // protocol: UDP
        p.appendBE16(0x0000)               // IP header checksum, patched below
        p.append(ipOctets: srcIP)
        p.append(ipOctets: dstIP)
        // UDP header
        p.appendBE16(srcPort)
        p.appendBE16(dstPort)
        p.appendBE16(udpLen)
        p.appendBE16(0x0000)               // UDP checksum, patched below
        p.append(payload)

        var bytes = [UInt8](p)
        let ipChecksum = PacketChecksum.internetChecksum(bytes[0..<20])
        bytes[10] = UInt8(ipChecksum >> 8); bytes[11] = UInt8(ipChecksum & 0xFF)

        var pseudoHeader = PacketChecksum.ipv4Bytes(srcIP) + PacketChecksum.ipv4Bytes(dstIP)
        pseudoHeader += [0x00, 17]
        pseudoHeader += [UInt8(udpLen >> 8), UInt8(udpLen & 0xFF)]
        var udpChecksum = PacketChecksum.internetChecksum(pseudoHeader + bytes[20...])
        if udpChecksum == 0x0000 { udpChecksum = 0xFFFF }  // RFC 768: 0 means "no checksum"
        bytes[26] = UInt8(udpChecksum >> 8); bytes[27] = UInt8(udpChecksum & 0xFF)

        return Data(bytes)
    }

    /// `ack`/`flags`/`options` generalize this beyond the original
    /// data-only, ack-hardcoded-to-0 builder (todo.md item 1): the plain
    /// relay path now needs the SYN-ACK, pure ACKs, FIN, and RST shapes too,
    /// same as `TLSSession.buildTCPPacket` in TLSInterceptor.swift.
    /// `options` is padded to a 4-byte boundary and the data-offset nibble
    /// is derived from the resulting header length, so the offset byte is
    /// 0x50 only for the no-options case, not hardcoded.
    private func buildIPv4TCPPacket(srcIP: String, dstIP: String,
                                    srcPort: UInt16, dstPort: UInt16,
                                    seq: UInt32, ack: UInt32 = 0,
                                    flags: UInt8 = 0x18,
                                    window: UInt16 = 65_535,
                                    payload: Data = Data(),
                                    options: Data = Data()) -> Data {
        var opts = options
        while opts.count % 4 != 0 { opts.append(0x00) }
        precondition(opts.count <= 40, "TCP options exceed the 40-byte maximum")
        let tcpHeaderLen = 20 + opts.count                     // multiple of 4, 20...60
        let dataOffsetByte = UInt8(tcpHeaderLen / 4) << 4      // upper nibble = header words

        let tcpLen   = UInt16(tcpHeaderLen + payload.count)
        let totalLen = UInt16(20 + tcpLen)
        var p = Data(capacity: Int(totalLen))
        // IPv4 header
        p.append(0x45)
        p.append(0x00)
        p.appendBE16(totalLen)
        p.appendBE16(0x0000)
        p.appendBE16(0x4000)
        p.append(64)
        p.append(6)                         // protocol: TCP
        p.appendBE16(0x0000)               // IP header checksum, patched below
        p.append(ipOctets: srcIP)
        p.append(ipOctets: dstIP)
        // TCP header
        p.appendBE16(srcPort)
        p.appendBE16(dstPort)
        p.appendBE32(seq)
        p.appendBE32(ack)
        p.append(dataOffsetByte)
        p.append(flags)
        p.appendBE16(window)
        p.appendBE16(0x0000)               // TCP checksum, patched below
        p.appendBE16(0x0000)               // urgent pointer
        p.append(opts)
        p.append(payload)

        var bytes = [UInt8](p)
        let ipChecksum = PacketChecksum.internetChecksum(bytes[0..<20])
        bytes[10] = UInt8(ipChecksum >> 8); bytes[11] = UInt8(ipChecksum & 0xFF)

        // TCP checksum covers the pseudo-header plus the whole segment
        // (header, options, payload). The checksum field itself is at a
        // fixed offset (IP 20 + TCP 16 = 36) regardless of options.
        var pseudoHeader = PacketChecksum.ipv4Bytes(srcIP) + PacketChecksum.ipv4Bytes(dstIP)
        pseudoHeader += [0x00, 6]
        pseudoHeader += [UInt8(tcpLen >> 8), UInt8(tcpLen & 0xFF)]
        let tcpChecksum = PacketChecksum.internetChecksum(pseudoHeader + bytes[20...])
        bytes[36] = UInt8(tcpChecksum >> 8); bytes[37] = UInt8(tcpChecksum & 0xFF)

        return Data(bytes)
    }

    /// `udpPayload` is the bare DNS message (NWConnection strips the UDP header).
    private func cacheDNSResponse(_ udpPayload: Data) {
        guard let parsed = DNSResponseParser.aRecords([UInt8](udpPayload)) else { return }
        for ip in parsed.ips { dnsCache[ip] = parsed.hostname }
    }

    // MARK: - Cleanup

    private func scheduleCleanup() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 60, repeating: 60)
        t.setEventHandler { [weak self] in
            self?.removeIdleSessions()
            self?.reevaluateTLSAccess()
        }
        t.resume()
        cleanupTimer = t
    }

    // Entitlement can be revoked (subscription expiry, refund) while the tunnel keeps
    // running for hours/days, so re-check alongside the existing 60s cleanup tick
    // instead of trusting the one-time check in start().
    private func reevaluateTLSAccess() {
        let shouldRun = SharedSettings.tlsInspectionEnabled
            && SharedSettings.tlsAccessGranted
            && TLSInterceptor.hasCompleteCAIdentity()
        if !shouldRun {
            if tlsInterceptor != nil {
                tlsInterceptor?.stop()
                tlsInterceptor = nil
                if SharedSettings.tlsInspectionEnabled && !SharedSettings.tlsAccessGranted {
                    SharedSettings.tlsInterceptorLastError = "TLS inspection is off - subscribe in Settings"
                }
            }
        } else if tlsInterceptor == nil {
            tlsInterceptor = TLSInterceptor(onPacket: onPacket)
        }
    }

    // MARK: - LAN connections without an answer

    private func noteUnanswered(_ key: SessionKey) {
        guard lanRoute?.contains(key.dstIP) == true else { return }
        let now = ProcessInfo.processInfo.systemUptime
        if let oldest = key.proto == 6 ? unansweredTCP.sent(key, now: now) : unansweredUDP.sent(key, now: now) { dropUnanswered(oldest) }
        scheduleUnansweredCheck()
    }

    private func dropUnanswered(_ key: SessionKey) {
        guard let session = sessions[key] else { return }
        removeSessionIfCurrent(key: key, session: session)
    }

    private func scheduleUnansweredCheck() {
        guard !unansweredCheckPending, !(unansweredTCP.isEmpty && unansweredUDP.isEmpty) else { return }
        unansweredCheckPending = true
        queue.asyncAfter(deadline: .now() + 1) { [weak self] in
            guard let self else { return }
            self.unansweredCheckPending = false
            guard self.running else { return }
            let now = ProcessInfo.processInfo.systemUptime
            (self.unansweredTCP.takeExpired(now: now) + self.unansweredUDP.takeExpired(now: now)).forEach(self.dropUnanswered)
            self.scheduleUnansweredCheck()
        }
    }

    private func removeIdleSessions() {
        let cutoff = Date().addingTimeInterval(-60)
        sessions = sessions.filter { _, session in
            // While data is unacknowledged the send timer decides: it gives up after about 40 seconds without an answer.
            if session.lastActivity < cutoff, session.sendWindow?.isDrained ?? true {
                endSignpostIfNoReply(session)
                session.endSending()
                session.connection.cancel()
                return false
            }
            return true
        }
    }

    /// Closes a session's relay-latency signpost interval when it's torn
    /// down without ever getting a reply relayed back (idle timeout,
    /// connection failure, or the peer closing first): the counterpart to
    /// the normal close in `receiveUDP`/`receiveTCP`. Without this, a
    /// never-answered flow (exactly the case this instrumentation exists to
    /// catch, e.g. a scan probe that times out) would leave its interval
    /// open forever instead of recording "no reply within N seconds".
    private func endSignpostIfNoReply(_ session: ActiveSession) {
        guard !session.firstReplyRecorded, let state = session.relaySignpostState else { return }
        session.firstReplyRecorded = true
        signposter.endInterval("relayFlow", state, "no reply")
    }

    /// Removes `key`'s entry only if it still points at `session`: a delayed
    /// teardown callback for an old flow must never evict a new flow that has
    /// since reclaimed the same 4-tuple key.
    private func removeSessionIfCurrent(key: SessionKey, session: ActiveSession) {
        guard sessions[key] === session else { return }
        if key.proto == 6 { unansweredTCP.remove(key) } else { unansweredUDP.remove(key) }
        endSignpostIfNoReply(session)
        session.endSending()
        session.connection.cancel()
        sessions.removeValue(forKey: key)
    }
}

// MARK: - Supporting types

struct SessionKey: Hashable {
    let srcPort: UInt16
    let dstIP: String
    let dstPort: UInt16
    let proto: UInt8
}

final class ActiveSession {
    let connection: NWConnection
    let srcIP: String
    let srcPort: UInt16
    var lastActivity: Date = Date()

    // TCP handshake/state tracking for the plain-relay path (todo.md item 1).
    // `clientISN` is the device's original SYN sequence number, kept so a
    // pre-handshake reset (the relay's own connection never reached .ready)
    // can still ack it correctly. `serverSeq`/`clientSeq` are only
    // meaningful once `handshakeCompleted` is true, which is set only when
    // our SYN-ACK is actually sent — deliberately deferred until the
    // relay's own NWConnection reaches .ready, since sending it earlier
    // would tell the device every filtered/dropped destination port is open.
    var clientISN: UInt32 = 0
    var clientSeq: UInt32 = 0
    /// Our next sequence number to the device. `sendWindow` owns it from the handshake until `endSending`.
    var serverSeq: UInt32 { sendWindow?.controlSequence ?? storedServerSeq }
    private var storedServerSeq: UInt32 = 100_000
    var synWindow: UInt16 = 0
    var sendWindow: TCPSendWindow?
    var sendTimer: DispatchSourceTimer?
    var sendDeadline = LazyDeadline()
    /// No upstream read is outstanding because the device has not taken what was already read.
    var receivePaused = false
    var upstream = UpstreamSendGate()
    /// Teardown left the connection open so bytes already acked to the device still go out.
    var cancelWhenSent = false
    var writeFailureLogged = false
    var synAckSeq: UInt32?
    var handshakeCompleted = false
    // Guards closeTCPSession against sending its teardown packet twice, e.g.
    // once for the device's own FIN and again for the relay connection's own
    // natural EOF arriving right after.
    var torndown = false
    // Limits the ACKs sent for device segments that arrive after teardown (#36).
    var teardownAcks = TeardownAckGate()
    // Set only when closeTCPSession's final packet was a FIN, not an RST.
    // forwardTCP's torndown-session branch uses this to decide whether a
    // packet arriving after teardown still needs a real ack (the device's
    // own closing FIN/data crossing ours) or can be silently absorbed (an
    // RST already gave the device a definitive, ack-free answer).
    var closedGracefully = false

    /// Signpost interval covering "session opened" → "first reply relayed
    /// back to the device". Ended once, on the first reply only: a
    /// long-lived session (e.g. a kept-alive TCP connection) would otherwise
    /// keep re-measuring the same already-answered interval on every
    /// subsequent packet.
    var relaySignpostState: OSSignpostIntervalState?
    var firstReplyRecorded = false

    init(connection: NWConnection, srcIP: String, srcPort: UInt16) {
        self.connection = connection
        self.srcIP = srcIP
        self.srcPort = srcPort
    }

    /// Stops sending to the device and returns the budget. Every path that ends or removes a session calls it.
    func endSending() {
        storedServerSeq = serverSeq
        sendWindow = nil
        sendTimer?.cancel()
        sendTimer = nil
    }
}

// MARK: - Data helpers (big-endian for IP/TCP/UDP headers)
extension Data {
    mutating func appendBE16(_ v: UInt16) {
        var x = v.bigEndian; append(Data(bytes: &x, count: MemoryLayout<UInt16>.size))
    }
    mutating func appendBE32(_ v: UInt32) {
        var x = v.bigEndian; append(Data(bytes: &x, count: MemoryLayout<UInt32>.size))
    }
    mutating func append(ipOctets ip: String) {
        ip.split(separator: ".").compactMap { UInt8($0) }.forEach { append($0) }
    }
}

// MARK: - DNS response parsing

/// Pure DNS response parser for the TLS bypass cache. Bounds-checks every read
/// and returns nil on any malformed input instead of trapping.
enum DNSResponseParser {
    /// Returns the first question's name and every IPv4 A record address in the answer section.
    static func aRecords(_ dns: [UInt8]) -> (hostname: String, ips: [String])? {
        guard dns.count >= 12, dns[2] & 0x80 != 0 else { return nil }   // QR bit: response
        let qdCount = Int(dns[4]) << 8 | Int(dns[5])
        let anCount = Int(dns[6]) << 8 | Int(dns[7])
        guard qdCount >= 1, anCount > 0 else { return nil }
        var i = 12
        var hostname = ""
        for q in 0..<qdCount {
            guard let q1 = readName(dns, at: i), q1.next + 4 <= dns.count else { return nil }
            if q == 0 { hostname = q1.name.lowercased() }
            i = q1.next + 4
        }
        guard !hostname.isEmpty else { return nil }
        var ips: [String] = []
        for _ in 0..<anCount {
            guard let rr = readName(dns, at: i), rr.next + 10 <= dns.count else { break }
            i = rr.next
            let rtype = Int(dns[i]) << 8 | Int(dns[i+1])
            let rclass = Int(dns[i+2]) << 8 | Int(dns[i+3])
            let rdLen = Int(dns[i+8]) << 8 | Int(dns[i+9])
            i += 10
            guard i + rdLen <= dns.count else { break }
            if rtype == 1, rclass & 0x7FFF == 1, rdLen == 4 {
                ips.append("\(dns[i]).\(dns[i+1]).\(dns[i+2]).\(dns[i+3])")
            }
            i += rdLen
        }
        return ips.isEmpty ? nil : (hostname, ips)
    }

    /// Reads a possibly compressed name at `start`; returns it and the offset just past it in the
    /// original record. Pointer hops are capped so a pointer loop cannot spin forever.
    static func readName(_ dns: [UInt8], at start: Int) -> (name: String, next: Int)? {
        var labels: [String] = []
        var i = start
        var end: Int?
        var hops = 0
        var total = 0
        while true {
            guard i >= 0, i < dns.count else { return nil }
            let len = Int(dns[i])
            if len == 0 {
                return (labels.joined(separator: "."), end ?? i + 1)
            } else if len & 0xC0 == 0xC0 {
                guard i + 1 < dns.count, hops < 16 else { return nil }
                if end == nil { end = i + 2 }
                i = (len & 0x3F) << 8 | Int(dns[i+1])
                hops += 1
            } else if len & 0xC0 == 0 {
                guard i + 1 + len <= dns.count else { return nil }
                total += len + 1
                guard total <= 255 else { return nil }
                labels.append(String(decoding: dns[(i+1)..<(i+1+len)], as: UTF8.self))
                i += 1 + len
            } else {
                return nil   // 0x40/0x80 label types are reserved
            }
        }
    }
}
