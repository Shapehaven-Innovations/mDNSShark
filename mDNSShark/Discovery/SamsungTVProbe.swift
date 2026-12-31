import Foundation
import DeviceFingerprint

/// Reads the description a Samsung TV publishes on port 8001. Sent only to devices with a Samsung MAC address.
enum SamsungTVProbe {
    static func probe(ip: String, timeout: TimeInterval) async -> (info: SamsungTVInfo?, reply: LANReply?) {
        guard SSDPDescriptionFetcher.isLANLocalAddress(ip), !ip.contains(":"), let url = URL(string: "http://\(ip):8001/api/v2/") else { return (nil, nil) }
        let reply = try? await LANFetch.data(for: URLRequest(url: url, timeoutInterval: timeout))
        return (reply.flatMap { $0.status == 200 ? SamsungTVInfo.parse($0.data) : nil }, reply)
    }
}
