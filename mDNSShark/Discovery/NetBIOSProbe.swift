import Foundation
import DeviceFingerprint

/// Sends a NetBIOS NBSTAT query to one host over UDP 137 and reads the name table and the MAC address of each reply.
final class NetBIOSProbe: Sendable {
    func probe(ip: String, pacer: UDPSendPacer, timeout: TimeInterval) async -> UDPAnswers<NetBIOSReply> {
        UDPAnswers(await UDPReplies.ask(ip: ip, port: 137, payload: NetBIOSPacket.nbstatQuery(), pacer: pacer, timeout: timeout), asked: ip, port: 137, decode: NetBIOSPacket.decode)
    }
}
