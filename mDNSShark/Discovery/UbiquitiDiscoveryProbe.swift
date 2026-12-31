import Foundation
import DeviceFingerprint

/// Sends a Ubiquiti discovery probe to one host: v1 first, then v2 when the host itself gave no readable answer.
final class UbiquitiDiscoveryProbe: Sendable {
    func probe(ip: String, pacer: UDPSendPacer, timeout: TimeInterval) async -> UDPAnswers<UbiquitiDiscoveryReply> {
        var answers = UDPAnswers<UbiquitiDiscoveryReply>()
        for payload in [UbiquitiDiscoveryPacket.probeV1(), UbiquitiDiscoveryPacket.probeV2()] where answers.own.isEmpty {
            answers.add(UDPAnswers(await UDPReplies.ask(ip: ip, port: 10_001, payload: payload, pacer: pacer, timeout: timeout), asked: ip, port: 10_001, decode: UbiquitiDiscoveryPacket.decode))
        }
        return answers
    }
}
