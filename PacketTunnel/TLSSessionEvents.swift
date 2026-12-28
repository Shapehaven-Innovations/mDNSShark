// PacketTunnel/TLSSessionEvents.swift
// Shared into the mDNSShark target (pbxproj exception set) so ExchangeRecorderTests can reach it.
import Foundation
import HTTPExchange

/// What is known about an intercepted connection once its ClientHello was read.
struct TLSSessionMeta {
    /// The ClientHello's server name, or the destination IP when it had none.
    let sni: String
    let dstIP: String
    let dstPort: UInt16
    let openedAt: Date
    /// False when verification was skipped for a LAN device; nil until the upstream handshake finished.
    var upstreamVerified: Bool?

    /// A connection that never finished the upstream handshake counts as not verified.
    var recorded: SessionMeta {
        SessionMeta(host: sni, destinationIP: dstIP, destinationPort: dstPort, upstreamVerified: upstreamVerified ?? false)
    }
}

/// Called on the session's own threads, never under one of its locks. Handlers must return at once and hold no strong reference to the tunnel.
struct TLSSessionEvents {
    var decrypted: (_ session: UInt64, _ direction: HTTPDirection, _ data: Data, _ meta: TLSSessionMeta) -> Void
    /// Once per session. `meta` is nil when it closed before the ClientHello, `reason` when the close gave none.
    /// A chunk already being read can still arrive after it.
    var closed: (_ session: UInt64, _ meta: TLSSessionMeta?, _ reason: CloseReason?) -> Void
}
