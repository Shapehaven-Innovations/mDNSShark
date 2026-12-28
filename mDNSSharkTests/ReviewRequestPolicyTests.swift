import Testing
import Foundation
@testable import mDNSShark

@Suite("Review request policy")
struct ReviewRequestPolicyTests {
    private let day: TimeInterval = 86_400
    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func freshDefaults() -> UserDefaults {
        UserDefaults(suiteName: "ReviewRequestPolicyTests.\(UUID().uuidString)")!
    }

    /// A policy past the launch and scan thresholds unless told otherwise.
    private func policy(_ defaults: UserDefaults, version: String = "1.0", launches: Int = 2, scans: Int = 3) -> ReviewRequestPolicy {
        let policy = ReviewRequestPolicy(defaults: defaults, appVersion: version)
        for _ in 0..<launches { policy.noteLaunch() }
        for _ in 0..<scans { policy.noteSuccessfulScan(deviceCount: 4) }
        return policy
    }

    @Test("the second foreground launch may ask, the first may not")
    func launchThreshold() {
        let defaults = freshDefaults()
        let p = policy(defaults, launches: 0)
        #expect(!p.consumeScanRequest(isQuiet: true, now: start)) // brand-new install
        p.noteLaunch()
        #expect(!p.consumeScanRequest(isQuiet: true, now: start))
        #expect(defaults.object(forKey: ReviewRequestPolicy.Key.lastAskedDate) == nil)
        p.noteLaunch()
        #expect(p.consumeScanRequest(isQuiet: true, now: start))
    }

    @Test("not quiet records nothing, and the same moment asks once quiet")
    func quietGating() {
        let defaults = freshDefaults()
        let p = policy(defaults)
        #expect(p.isDue(now: start))
        #expect(!p.consumeScanRequest(isQuiet: false, now: start))
        #expect(defaults.object(forKey: ReviewRequestPolicy.Key.lastAskedDate) == nil)
        #expect(defaults.string(forKey: ReviewRequestPolicy.Key.lastAskedVersion) == nil)
        #expect(p.consumeScanRequest(isQuiet: true, now: start))
        #expect(!p.isDue(now: start))
    }

    @Test("quiet needs an active scene and every activity flag off")
    func quietComposition() {
        func quiet(scanning: Bool = false, bluetoothScanning: Bool = false, readingDeviceInfo: Bool = false,
                   tunnelActive: Bool = false, capturing: Bool = false, gateInFlight: Bool = false,
                   securityRefreshing: Bool = false, sceneActive: Bool = true) -> Bool {
            ReviewRequestPolicy.isQuiet(scanning: scanning, bluetoothScanning: bluetoothScanning,
                                        readingDeviceInfo: readingDeviceInfo, tunnelActive: tunnelActive,
                                        capturing: capturing, gateInFlight: gateInFlight,
                                        securityRefreshing: securityRefreshing, sceneActive: sceneActive)
        }
        #expect(quiet())
        #expect(!quiet(scanning: true))
        #expect(!quiet(bluetoothScanning: true))
        #expect(!quiet(readingDeviceInfo: true))
        #expect(!quiet(tunnelActive: true))
        #expect(!quiet(capturing: true))
        #expect(!quiet(gateInFlight: true))
        #expect(!quiet(securityRefreshing: true))
        #expect(!quiet(sceneActive: false))
    }

    @Test("a last ask dated in the future, after a clock rollback, does not ask")
    func clockRolledBack() {
        let defaults = freshDefaults()
        #expect(policy(defaults, version: "1.0").consumeScanRequest(isQuiet: true, now: start))
        let next = ReviewRequestPolicy(defaults: defaults, appVersion: "1.1")
        #expect(!next.consumeScanRequest(isQuiet: true, now: start - 30 * day))
        #expect(defaults.object(forKey: ReviewRequestPolicy.Key.lastAskedDate) as? Date == start)
    }

    @Test("a new version with fewer than two launches does not ask")
    func newVersionUnderLaunchThreshold() {
        let p = policy(freshDefaults(), version: "2.0", launches: 1)
        #expect(!p.consumeScanRequest(isQuiet: true, now: start))
        p.noteLaunch()
        #expect(p.consumeScanRequest(isQuiet: true, now: start))
    }

    @Test("asks once per app version, even after the throttle")
    func oncePerVersion() {
        let defaults = freshDefaults()
        let p = policy(defaults)
        #expect(p.consumeScanRequest(isQuiet: true, now: start))
        #expect(!p.consumeScanRequest(isQuiet: true, now: start + 1))
        #expect(!p.consumeScanRequest(isQuiet: true, now: start + 200 * day))
        #expect(defaults.string(forKey: ReviewRequestPolicy.Key.lastAskedVersion) == "1.0")
        #expect(defaults.object(forKey: ReviewRequestPolicy.Key.lastAskedDate) as? Date == start)
    }

    @Test("a new version still waits out the 30 days")
    func throttledFor30Days() {
        let defaults = freshDefaults()
        #expect(policy(defaults, version: "1.0").consumeScanRequest(isQuiet: true, now: start))
        let next = ReviewRequestPolicy(defaults: defaults, appVersion: "1.1")
        #expect(!next.consumeScanRequest(isQuiet: true, now: start + 29 * day))
        #expect(defaults.string(forKey: ReviewRequestPolicy.Key.lastAskedVersion) == "1.0")
        #expect(next.consumeScanRequest(isQuiet: true, now: start + 30 * day))
        #expect(defaults.string(forKey: ReviewRequestPolicy.Key.lastAskedVersion) == "1.1")
        #expect(defaults.object(forKey: ReviewRequestPolicy.Key.lastAskedDate) as? Date == start + 30 * day)
    }

    // MARK: - Post-scan trigger

    @Test("scans that find fewer than two devices do not count")
    func scansUnderTwoDevicesDoNotCount() {
        let defaults = freshDefaults()
        let p = policy(defaults, scans: 0)
        for _ in 0..<10 { p.noteSuccessfulScan(deviceCount: 1) }
        p.noteSuccessfulScan(deviceCount: 0)
        #expect(defaults.integer(forKey: ReviewRequestPolicy.Key.successfulScanCount) == 0)
        #expect(!p.isDueAfterScan(now: start))
    }

    @Test("the third successful scan makes the post-scan ask possible")
    func thirdSuccessfulScan() {
        let p = policy(freshDefaults(), scans: 0)
        p.noteSuccessfulScan(deviceCount: 5)
        p.noteSuccessfulScan(deviceCount: 2)
        #expect(!p.isDueAfterScan(now: start))
        p.noteSuccessfulScan(deviceCount: 3)
        #expect(p.isDueAfterScan(now: start))
    }

    @Test("good scans do not skip the launch threshold")
    func launchThresholdStillApplies() {
        let p = policy(freshDefaults(), launches: 1, scans: 0)
        for _ in 0..<3 { p.noteSuccessfulScan(deviceCount: 4) }
        #expect(!p.isDueAfterScan(now: start))
        p.noteLaunch()
        #expect(p.isDueAfterScan(now: start))
    }

    @Test("a post-scan ask needs the scan count, quiet, and records once")
    func consumeScanRequestRules() {
        let defaults = freshDefaults()
        let p = policy(defaults, scans: 0)
        #expect(!p.consumeScanRequest(isQuiet: true, now: start)) // no scans yet
        for _ in 0..<3 { p.noteSuccessfulScan(deviceCount: 4) }
        #expect(!p.consumeScanRequest(isQuiet: false, now: start))
        #expect(defaults.object(forKey: ReviewRequestPolicy.Key.lastAskedDate) == nil)
        #expect(p.consumeScanRequest(isQuiet: true, now: start))
        #expect(!p.consumeScanRequest(isQuiet: true, now: start + 1)) // once per version
    }

    @Test("an ask made by an older version still waits thirty days")
    func anOlderVersionsAskStillWaitsThirtyDays() {
        let defaults = freshDefaults()
        #expect(policy(defaults, version: "1.15").consumeScanRequest(isQuiet: true, now: start))
        let next = ReviewRequestPolicy(defaults: defaults, appVersion: "2.0")
        #expect(!next.isDueAfterScan(now: start + 29 * day))
        #expect(next.isDueAfterScan(now: start + 30 * day))
    }

    @Test("the scan count survives a version bump")
    func scanCountSurvivesVersionBump() {
        let defaults = freshDefaults()
        let old = policy(defaults, version: "1.0", scans: 0)
        for _ in 0..<3 { old.noteSuccessfulScan(deviceCount: 4) }
        #expect(old.consumeScanRequest(isQuiet: true, now: start))
        let next = ReviewRequestPolicy(defaults: defaults, appVersion: "1.1")
        #expect(next.isDueAfterScan(now: start + 30 * day))
    }

    #if DEBUG
    @Test("debug force skips the scan threshold but not the launch or throttle rules")
    func debugForce() {
        let defaults = freshDefaults()
        let p = policy(defaults, scans: 0)
        defaults.set(true, forKey: ReviewRequestPolicy.Key.debugForce)
        #expect(p.isDueAfterScan(now: start))
        #expect(p.consumeScanRequest(isQuiet: true, now: start))
        #expect(!p.isDueAfterScan(now: start + 1))
    }
    #endif
}

@MainActor
@Suite("Launches in which the rating prompt is held back")
struct ReviewAskGuardTests {
    @Test func paywallShownBlocksTheLaunch() {
        let askGuard = ReviewAskGuard()
        askGuard.notePaywallShown()
        #expect(!askGuard.mayAsk(iosWarningPresent: false))
    }

    @Test func iosWarningBlocksTheLaunch() {
        #expect(!ReviewAskGuard().mayAsk(iosWarningPresent: true))
    }

    @Test func cleanLaunchMayAsk() {
        #expect(ReviewAskGuard().mayAsk(iosWarningPresent: false))
    }
}
