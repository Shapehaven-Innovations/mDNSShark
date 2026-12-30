import Foundation
import DeviceFingerprint

/// Reads the description a Samsung TV publishes on port 8001. Sent only to devices with a Samsung MAC address.
enum SamsungTVProbe {
    static func probe(ip: String, timeout: TimeInterval) async -> SamsungTVInfo? {
        guard SSDPDescriptionFetcher.isLANLocalAddress(ip), !ip.contains(":"), let url = URL(string: "http://\(ip):8001/api/v2/") else { return nil }
        guard let (data, response) = try? await LANFetch.data(for: URLRequest(url: url, timeoutInterval: timeout)),
              (response as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        return SamsungTVInfo.parse(data)
    }
}
