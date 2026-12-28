// mDNSShark/App/ReviewRequestPolicy.swift
import Foundation

/// Decides when the App Store rating prompt may be requested. Holds no UI and no platform types, so the view layer only calls StoreKit.
struct ReviewRequestPolicy {
    static let launchesNeeded = 2
    static let minimumDaysBetweenAsks = 30
    /// A scan counts as a success moment only when it found at least this many devices.
    static let minimumDevicesForSuccessfulScan = 2
    static let successesNeeded = 3

    /// The moments that count toward the ask.
    enum SuccessKind: Equatable {
        case scan(deviceCount: Int)
        /// A share the user completed; a cancelled one is not reported.
        case share
        case captureStopped(packets: Int)

        var counts: Bool {
            switch self {
            case .scan(let deviceCount): return deviceCount >= ReviewRequestPolicy.minimumDevicesForSuccessfulScan
            case .share: return true
            case .captureStopped(let packets): return packets > 0
            }
        }
    }

    enum Key {
        static let launchCount = "review.launchCount"
        static let lastAskedDate = "review.lastAskedDate"
        static let lastAskedVersion = "review.lastAskedVersion"
        static let successCount = "review.successCount"
        /// Written by versions that counted scans only; read until the first new success.
        static let oldScanCount = "review.successfulScanCount"
        #if DEBUG
        /// Debug builds only: skips the scan threshold so the flow can be tried in the Simulator.
        static let debugForce = "review.debugForce"
        #endif
    }

    private let defaults: UserDefaults
    private let appVersion: String

    init(defaults: UserDefaults = .standard,
         appVersion: String = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "") {
        self.defaults = defaults
        self.appVersion = appVersion
    }

    /// Call once per foreground launch; new users are not asked until `launchesNeeded` of them.
    func noteLaunch() {
        defaults.set(defaults.integer(forKey: Key.launchCount) + 1, forKey: Key.launchCount)
    }

    /// The count is lifetime, not per version.
    func noteSuccess(_ kind: SuccessKind) {
        guard kind.counts else { return }
        defaults.set(successCount + 1, forKey: Key.successCount)
        defaults.removeObject(forKey: Key.oldScanCount)
    }

    var successCount: Int { defaults.integer(forKey: Key.successCount) + defaults.integer(forKey: Key.oldScanCount) }

    /// Rows that count toward a successful scan: everything but the assumed gateway and this phone.
    static func countedDevices(_ devices: [DiscoveredDevice], ownAddressKeys: Set<String>) -> Int {
        devices.filter { device in
            !device.isAssumedGateway
                && ownAddressKeys.isDisjoint(with: ([device.ipAddress] + device.addresses).map(LocalInterfaces.addressMatchKey))
        }.count
    }

    /// True only when nothing the system alert could interrupt is running and the scene is active.
    static func isQuiet(scanning: Bool, bluetoothScanning: Bool, readingDeviceInfo: Bool, tunnelActive: Bool,
                        capturing: Bool, gateInFlight: Bool, securityRefreshing: Bool, sceneActive: Bool) -> Bool {
        sceneActive && !(scanning || bluetoothScanning || readingDeviceInfo || tunnelActive
                         || capturing || gateInFlight || securityRefreshing)
    }

    /// The launch and throttle rules alone, recording nothing; a last ask dated in the future (clock rolled back) also blocks.
    func isDue(now: Date = Date()) -> Bool {
        guard defaults.integer(forKey: Key.launchCount) >= Self.launchesNeeded else { return false }
        guard defaults.string(forKey: Key.lastAskedVersion) != appVersion else { return false }
        if let last = defaults.object(forKey: Key.lastAskedDate) as? Date,
           now.timeIntervalSince(last) < TimeInterval(Self.minimumDaysBetweenAsks) * 86_400 {
            return false
        }
        return true
    }

    /// `isDue` plus enough successes: the rule for asking right after one of them.
    func isDueAfterSuccess(now: Date = Date()) -> Bool {
        guard isDue(now: now) else { return false }
        #if DEBUG
        if defaults.bool(forKey: Key.debugForce) { return true }
        #endif
        return successCount >= Self.successesNeeded
    }

    /// True when a prompt may be requested now; a true result is recorded as this version's ask.
    func consumeRequest(isQuiet: Bool, now: Date = Date()) -> Bool {
        guard isQuiet, isDueAfterSuccess(now: now) else { return false }
        recordAsk(now: now)
        return true
    }

    private func recordAsk(now: Date) {
        defaults.set(now, forKey: Key.lastAskedDate)
        defaults.set(appVersion, forKey: Key.lastAskedVersion)
    }
}

/// Per-launch facts the policy cannot see: a paywall was shown, or this device's iOS warning is up. Either one blocks the ask for this launch.
@MainActor
final class ReviewAskGuard {
    static let shared = ReviewAskGuard()
    private var paywallShown = false

    func notePaywallShown() { paywallShown = true }

    func mayAsk(iosWarningPresent: Bool) -> Bool { !paywallShown && !iosWarningPresent }
}

/// Where the About "Send feedback" row sends people, so unhappy users have a direct path that is not a review.
enum ReviewPrompt {
    static let feedbackURL = URL(string: "https://github.com/Shapehaven-Innovations/mDNSShark/issues/new")!
}
