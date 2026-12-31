import Foundation
import Network

/// Sends the scanner's own connections straight over Wi-Fi while a capture runs, so they never enter the capture tunnel.
/// Each connection asks as it starts, from any thread; without a Wi-Fi interface set, nothing changes.
final class ScanRoute: @unchecked Sendable {
    static let shared = ScanRoute()
    /// The switch in the Packets menu. The name is older than what it does, so a stored choice is kept.
    static let settingKey = "hideOwnScanTraffic"
    static let settingDefault = true

    private let lock = NSLock()
    private var wifiIndex: UInt32?

    func set(wifiIndex: UInt32?) { lock.withLock { self.wifiIndex = wifiIndex } }

    static func leavesOutScan(in defaults: UserDefaults = .standard) -> Bool {
        defaults.object(forKey: settingKey) as? Bool ?? settingDefault
    }

    /// The Wi-Fi interface to use, or nil when connections go the way the system picks.
    static func wifiIndex(isCapturing: Bool, includesLAN: Bool, leavesOutScan: Bool,
                          interfaces: () -> [LocalInterfaces.Interface] = { LocalInterfaces.interfaces() }) -> UInt32? {
        guard isCapturing, includesLAN, leavesOutScan else { return nil }
        let list = interfaces()
        guard LocalInterfaces.ownAddresses(from: list).isOnWiFi, let name = LocalInterfaces.primaryInterface(from: list)?.name else { return nil }
        let index = if_nametoindex(name)
        return index == 0 ? nil : index
    }

    /// True when the connection goes directly, outside the capture.
    func apply(to parameters: NWParameters) -> Bool {
        guard lock.withLock({ wifiIndex }) != nil else { return false }
        parameters.requiredInterfaceType = .wifi
        return true
    }

    /// True when the socket goes directly, outside the capture. A socket that cannot be bound keeps the system's route.
    func bind(_ sock: Int32) -> Bool {
        guard var index = lock.withLock({ wifiIndex }) else { return false }
        return setsockopt(sock, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0
    }
}
