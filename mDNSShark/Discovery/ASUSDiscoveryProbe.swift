import Foundation
import DeviceFingerprint

/// Sends an ASUS `infosvr` discovery probe to one host on UDP port 9999. ASUS routers and AiMesh nodes answer.
/// They reply to 255.255.255.255 at the port that asked, which iOS delivers only with the multicast entitlement.
final class ASUSDiscoveryProbe: Sendable {
    func probe(ip: String, pacer: UDPSendPacer, timeout: TimeInterval) async -> UDPAnswers<ASUSDiscoveryReply> {
        UDPAnswers(await UDPReplies.ask(ip: ip, port: 9_999, payload: ASUSDiscoveryPacket.probe(), pacer: pacer, timeout: timeout), asked: ip, port: 9_999, decode: ASUSDiscoveryPacket.decode)
    }
}
