import Foundation
import Combine
import CoreBluetooth

enum BLEAuthorization: Equatable {
    case undetermined, allowed, denied, restricted

    /// Reads the `CBManager.authorization` class property, which never shows the permission prompt.
    static func current() -> BLEAuthorization {
        switch CBManager.authorization {
        case .allowedAlways: return .allowed
        case .notDetermined: return .undetermined
        case .restricted: return .restricted
        case .denied: return .denied
        @unknown default: return .denied
        }
    }
}

enum BLEPowerState: Equatable {
    case unknown, resetting, unsupported, poweredOff, poweredOn

    /// `.unauthorized` maps to `.unknown` because authorization is tracked on its own through `BLEAuthorization`.
    init(_ state: CBManagerState) {
        switch state {
        case .poweredOn: self = .poweredOn
        case .poweredOff: self = .poweredOff
        case .unsupported: self = .unsupported
        case .resetting: self = .resetting
        case .unknown, .unauthorized: self = .unknown
        @unknown default: self = .unknown
        }
    }
}

enum BLECentralEvent: Equatable {
    case power(BLEPowerState)
    case sighting(BLESighting)
}

/// A Classic Bluetooth device in use by the system, which CoreBluetooth never lists.
struct SystemConnection: Hashable {
    enum Kind { case audio, controller }
    var kind: Kind
    var name: String
    /// The identifier of the audio route, as iOS gives it.
    var uid: String?
    /// The audio profile: A2DP, HFP or LE Audio.
    var portType: String?
    var vendorName: String?
    var productCategory: String?
}

/// The seam between the view model and CoreBluetooth, so tests can drive scans with a fake.
@MainActor
protocol BLECentral: AnyObject {
    var events: AnyPublisher<BLECentralEvent, Never> { get }
    var powerState: BLEPowerState { get }
    func startScan(allowDuplicates: Bool)
    func stopScan()
    /// The Low Energy devices iOS is connected to. They often stop advertising, so a scan misses them. Nothing is connected here.
    func connectedPeripherals() -> [BLESighting]
    /// The audio device and game controllers in use. Only read, so playback and input stay with the system.
    func systemConnections() -> [SystemConnection]
    /// Connects, reads Device Information and Battery, and disconnects on every exit path.
    func readDeviceInformation(identifier: UUID, timeout: Duration) async -> Result<BLEDeviceInfo, BLEReadError>
}
