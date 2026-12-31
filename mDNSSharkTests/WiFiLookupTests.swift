import Foundation
import Testing
@testable import mDNSShark

@Suite("A host that answered only over a cable is looked up over Wi-Fi")
@MainActor
struct WiFiLookupTests {
    private let cable = "169.254.183.255", lan = "203.0.113.10"

    private func row(_ type: String, host: String? = "Mac.local.") -> NetworkScanner.Device {
        let device = NetworkScanner.Device(serviceName: "Mac", serviceDomain: "local.", serviceType: type)
        device.hostName = host
        device.resolveSettled = true
        return device
    }

    @Test("the Mac on a cable is one device with both addresses")
    func cableOnlyHostJoinsItsWiFiAddress() {
        let scanner = NetworkScanner()
        scanner.wifiLookup = { _, done in done("203.0.113.10") }
        let ssh = row("_ssh._tcp")
        let sweep = NetworkScanner.Device(serviceName: lan, serviceDomain: "local", serviceType: "tcp")
        sweep.resolvedIPAddress = lan
        sweep.resolveSettled = true
        scanner.recordAddresses([cable], for: ssh)
        let plan = NetworkScanViewModel.plan(raw: [ssh, sweep], own: .none, remembered: [:])
        #expect(plan.effectiveIPByRow == [lan, lan])
        #expect(plan.addressesByEffectiveIP == [lan: [lan, cable]])
    }

    @Test("a later cable answer does not replace the Wi-Fi address")
    func laterCableAnswerKeepsWiFiAddress() {
        let scanner = NetworkScanner()
        scanner.wifiLookup = { _, done in done("203.0.113.10") }
        let ssh = row("_ssh._tcp")
        scanner.recordAddresses([cable], for: ssh)
        scanner.recordAddresses([cable, "fe80::1%en2"], for: ssh)
        #expect(ssh.resolvedIPAddress == lan)
    }

    @Test("one question per host, and none for a host with a network address or without a name")
    func asksOncePerHost() {
        let scanner = NetworkScanner()
        var asked: [String] = []
        scanner.wifiLookup = { host, done in asked.append(host); done(nil) }
        let ssh = row("_ssh._tcp")
        scanner.recordAddresses([cable], for: ssh)
        scanner.recordAddresses([cable], for: row("_smb._tcp", host: "mac.local"))
        scanner.recordAddresses([cable, lan], for: row("_http._tcp", host: "Other.local."))
        scanner.recordAddresses([cable], for: row("_ipp._tcp", host: nil))
        #expect(asked == ["Mac.local."])
        #expect(ssh.resolvedIPAddress == cable)
    }

    @Test("an answer after the scan was restarted is dropped")
    func lateAnswerIsDropped() {
        let scanner = NetworkScanner()
        scanner.discover = { _, _ in }
        scanner.sweep = { _ in }
        var answer: ((String?) -> Void)?
        scanner.wifiLookup = { _, done in answer = done }
        let ssh = row("_ssh._tcp")
        scanner.recordAddresses([cable], for: ssh)
        scanner.scanNetwork(duration: 60)
        answer?(lan)
        #expect(ssh.resolvedIPAddress == cable)
        scanner.cancelScan()
    }
}
