// mDNSSharkTests/RefusedOnlyProbeTests.swift
import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("A host known only by a refused connection is probed like any other")
struct RefusedOnlyProbeTests {
    private final class Recorder {
        var probes: [String] = []
        var triggers: [String] = []
    }

    private let phone = "10.10.30.5"
    private let gateway = "10.10.30.1"
    private let host = "10.10.30.40"
    private let appleMAC = "f0:d1:a9:01:02:03"
    private let paxMAC = "00:17:6f:01:02:03"
    private let fast = PaymentVendorGate.Timing(pollInterval: .milliseconds(10), maxWait: .milliseconds(30))

    private func viewModel(_ rec: Recorder, gateways: [String]? = nil, arp: ARPLookup = .hidden,
                           triggerReply: String? = nil) -> NetworkScanViewModel {
        let subnet = LocalInterfaces.IPv4Subnet(network: LocalInterfaces.ipv4Value("10.10.30.0")!, prefixLength: 24)
        let own = LocalInterfaces.OwnAddresses(primary: [phone], all: [phone], ipv4Subnets: [subnet],
                                               gatewaysIPv4: gateways ?? [gateway])
        return NetworkScanViewModel(
            ownAddresses: { own },
            probe: { ip, _ in rec.probes.append(ip) },
            descriptionFetch: { _, _ in }, googleWifi: { _ in },
            arpLookup: { _ in arp },
            arpTrigger: { ip in rec.triggers.append(ip); return triggerReply },
            vendorGateTiming: fast)
    }

    private func sweepRow(_ ip: String, _ answer: SweepAnswer? = .refused(port: 80)) -> NetworkScanner.Device {
        let row = NetworkScanner.Device(serviceName: ip, serviceDomain: "local", serviceType: "tcp")
        row.resolvedIPAddress = ip
        row.resolveSettled = true
        row.sweepAnswer = answer
        return row
    }

    /// The view model first receives the idle scanner's empty list; let it land before applying rows by hand.
    private func initialPublish() async {
        try? await Task.sleep(for: .milliseconds(400))
    }

    private func waitUntil(_ condition: () -> Bool) async {
        for _ in 0..<300 where !condition() { try? await Task.sleep(for: .milliseconds(10)) }
    }

    @Test func hiddenARPHostIsProbedWithoutAMAC() throws {
        let rec = Recorder()
        let vm = viewModel(rec)
        let device = try #require(vm.merge(raw: [sweepRow(host)]).first)
        #expect(rec.probes == [host] && rec.triggers.isEmpty)
        #expect(!device.probesSettled && device.paymentVendorSkip == nil)
        _ = vm.merge(raw: [sweepRow(host)])
        #expect(rec.probes == [host])
        vm.ingestEnrichment(ip: host, enrichments: [])
        #expect(vm.merge(raw: [sweepRow(host)]).first?.probesSettled == true)
    }

    @Test func missingARPEntryWaitsForTheTriggerThenProbes() async {
        let rec = Recorder()
        let vm = viewModel(rec, arp: .missing)
        await initialPublish()
        vm.apply(raw: [sweepRow(host)])
        #expect(vm.devices.first?.probesSettled == false)
        await waitUntil { !rec.probes.isEmpty }
        #expect(rec.triggers == [host])
        #expect(rec.probes == [host])
    }

    @Test func aMACFromTheTriggerReplyLetsTheGateDecide() async {
        let rec = Recorder()
        let vm = viewModel(rec, arp: .missing, triggerReply: appleMAC)
        await initialPublish()
        vm.apply(raw: [sweepRow(host)])
        await waitUntil { !rec.probes.isEmpty }
        #expect(rec.probes == [host])
    }

    @Test func aReadableMACIsGatedAsBefore() {
        let clear = Recorder()
        _ = viewModel(clear, arp: .resolved(appleMAC)).merge(raw: [sweepRow(host)])
        #expect(clear.probes == [host])
        let payment = Recorder()
        let skipped = viewModel(payment, arp: .resolved(paxMAC)).merge(raw: [sweepRow(host)])
        #expect(payment.probes.isEmpty)
        #expect(skipped.first?.paymentVendorSkip != nil && skipped.first?.probesSettled == true)
    }

    /// A refused answer is as good as an open one for the gate: both sweep outcomes probe the same way.
    @Test func refusedAndOpenSweepRowsAreProbedAlike() {
        for answer in [SweepAnswer.refused(port: 80), .open(port: 80), nil] {
            let rec = Recorder()
            _ = viewModel(rec).merge(raw: [sweepRow(host, answer)])
            #expect(rec.probes == [host])
        }
    }

    @Test func reviewCountLeavesOutTheAssumedGatewayAndThisPhone() {
        var assumed = DiscoveredDevice(hostname: "gw", ipAddress: gateway)
        assumed.isAssumedGateway = true
        let own = DiscoveredDevice(hostname: "phone", ipAddress: phone)
        let ownByAddress = DiscoveredDevice(hostname: "phone", ipAddress: "10.10.30.6", addresses: ["10.10.30.6", "fe80::1%en0"])
        let other = DiscoveredDevice(hostname: "other", ipAddress: host)
        let keys = Set([phone, "fe80::1"].map(LocalInterfaces.addressMatchKey))
        #expect(ReviewRequestPolicy.countedDevices([assumed, own, ownByAddress, other], ownAddressKeys: keys) == 1)
    }

    @Test func probeConfirmationKeepsItsOffNetworkWording() {
        #expect(DeviceDetailView.probeConfirmation(ip: "10.10.10.87", phoneCIDRs: ["10.10.30.0/24"])
                == "10.10.10.87 is outside 10.10.30.0/24. mDNSShark will send its standard probes (about 50 packets) to this one address through your router. The payment-terminal check cannot run across a router. Only probe networks you are allowed to test.")
    }
}
