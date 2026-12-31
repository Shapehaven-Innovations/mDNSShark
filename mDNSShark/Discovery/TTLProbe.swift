import Foundation
import DeviceFingerprint

/// Reads the TTL off a real reply to the NBSTAT query. An ICMP error would not do: Darwin gives an unconnected UDP socket no
/// notice of one. Only hosts that speak NetBIOS answer, and the TTL is the weakest hint of a system there is (see `guessOSFamily`).
final class TTLProbe: Sendable {
    func probe(ip: String, pacer: UDPSendPacer, timeout: TimeInterval) async -> (ttl: UInt8?, answers: UDPAnswers<NetBIOSReply>) {
        let replies = await UDPReplies.ask(ip: ip, port: 137, payload: NetBIOSPacket.nbstatQuery(), pacer: pacer, timeout: timeout)
        return (replies.kept.first { $0.sender == ip }?.ttl, UDPAnswers(replies, asked: ip, port: 137, decode: NetBIOSPacket.decode))
    }
}
