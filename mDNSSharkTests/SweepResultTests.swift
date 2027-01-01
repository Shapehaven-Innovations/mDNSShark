// mDNSSharkTests/SweepResultTests.swift
import Testing
import Foundation
import Network
import Combine
import Darwin
@testable import mDNSShark

@MainActor
@Suite("A sweep reports only what this scan heard")
struct SweepResultTests {
    typealias Subnet = LocalInterfaces.IPv4Subnet

    /// Collects the completions of the sweeps a scanner starts, so a test decides when each one lands.
    private final class HeldSweeps {
        var completions: [(SweepResult) -> Void] = []
    }

    private func heldScanner() -> (NetworkScanner, HeldSweeps) {
        let scanner = NetworkScanner()
        let held = HeldSweeps()
        scanner.sweep = { held.completions.append($0) }
        scanner.discover = { _, _ in }
        return (scanner, held)
    }

    private func lists(_ scanner: NetworkScanner, _ ip: String) -> Bool {
        scanner.devices.contains { $0.resolvedIPAddress == ip }
    }

    private func mainQueueDrained() async {
        await withCheckedContinuation { continuation in
            DispatchQueue.main.async { continuation.resume() }
        }
    }

    /// A sweep of 10.254.254.0/29 as 10.254.254.2 unless told otherwise, where only the `answering` addresses answer.
    /// With no reported gateway the guess is .1.
    private func sweep(answering: [String: SweepAnswer], own: String = "10.254.254.2",
                       subnet: Subnet = Subnet(network: 0x0AFEFE00, prefixLength: 29), gateways: [String] = []) async -> SweepResult {
        let local = LocalDeviceScanner()
        local.ownAddressesProvider = {
            LocalInterfaces.OwnAddresses(primary: [own], all: [own], primarySubnet: subnet)
        }
        local.gatewaysProvider = { gateways }
        local.probeOverride = { ip, completion in
            DispatchQueue.global().async { completion(answering[ip]) }
        }
        let result = await withCheckedContinuation { continuation in
            local.scanLocalSubnet { continuation.resume(returning: $0) }
        }
        withExtendedLifetime(local) {}
        return result
    }

    // MARK: - Gateway

    @Test func silentGatewayIsListedAsAssumed() async {
        let result = await sweep(answering: ["10.254.254.3": .open(port: 80)])
        #expect(result.addresses.sorted() == ["10.254.254.1", "10.254.254.3"])
        #expect(result.assumedGateway == "10.254.254.1")
    }

    @Test func answeringGatewayIsNotAssumed() async {
        let result = await sweep(answering: ["10.254.254.1": .open(port: 80), "10.254.254.3": .open(port: 80)])
        #expect(result.addresses.sorted() == ["10.254.254.1", "10.254.254.3"])
        #expect(result.assumedGateway == nil)
    }

    @Test func sweepRecordsOpenAndRefusedPerAddress() async {
        let answers: [String: SweepAnswer] = ["10.254.254.1": .refused(port: 80), "10.254.254.3": .open(port: 80)]
        let result = await sweep(answering: answers)
        #expect(result.answers == answers)
        #expect(result.assumedGateway == nil)
    }

    /// On a wide subnet only the phone's /24 is swept, so a gateway elsewhere has to be asked before it can be called silent.
    @Test func gatewayOutsideTheSweptRangeIsStillAsked() async {
        let result = await sweep(answering: ["10.254.0.1": .refused(port: 80)], own: "10.254.5.2",
                                 subnet: Subnet(network: 0x0AFE0000, prefixLength: 16), gateways: ["10.254.0.1"])
        #expect(result.addresses == ["10.254.0.1"])
        #expect(result.assumedGateway == nil)
    }

    @Test func sweepAnswerReachesAnAlreadyListedRow() {
        let (scanner, held) = heldScanner()
        scanner.scanNetwork(duration: 5)
        defer { scanner.cancelScan() }
        let browsed = NetworkScanner.Device(serviceName: "Host", serviceDomain: "local.", serviceType: "_http._tcp.")
        browsed.resolvedIPAddress = "192.0.2.9"
        scanner.devices.append(browsed)
        var publishes = 0
        let subscription = scanner.$devices.dropFirst().sink { _ in publishes += 1 }
        defer { subscription.cancel() }
        held.completions[0](SweepResult(addresses: ["192.0.2.9"], assumedGateway: nil, answers: ["192.0.2.9": .refused(port: 80)]))
        #expect(scanner.devices.filter { $0.resolvedIPAddress == "192.0.2.9" }.count == 1)
        #expect(browsed.sweepAnswer == .refused(port: 80))
        #expect(publishes > 0)
    }

    @Test func sweepWithoutAnAddressStillCompletes() async throws {
        let local = LocalDeviceScanner()
        local.ownAddressesProvider = { LocalInterfaces.OwnAddresses.none }
        var result: SweepResult?
        local.scanLocalSubnet { result = $0 }
        // Polled rather than awaited, so a missing completion fails the test instead of hanging it.
        for _ in 0..<100 where result == nil { try await Task.sleep(for: .milliseconds(10)) }
        #expect(result == SweepResult(addresses: [], assumedGateway: nil))
    }

    @Test func onlyTheAssumedGatewayRowIsMarked() {
        let (scanner, held) = heldScanner()
        scanner.scanNetwork(duration: 5)
        defer { scanner.cancelScan() }
        held.completions[0](SweepResult(addresses: ["192.0.2.1", "192.0.2.5"], assumedGateway: "192.0.2.1",
                                        answers: ["192.0.2.5": .open(port: 80)]))
        #expect(scanner.devices.first { $0.resolvedIPAddress == "192.0.2.1" }?.isAssumed == true)
        #expect(scanner.devices.first { $0.resolvedIPAddress == "192.0.2.5" }?.isAssumed == false)
        #expect(scanner.devices.first { $0.resolvedIPAddress == "192.0.2.5" }?.sweepAnswer == .open(port: 80))
    }

    /// A sweep row listed first must not cost the host the facts its Bonjour TXT record carries.
    @Test func txtFactsSurviveASweepRowArrivingFirst() throws {
        let vm = NetworkScanViewModel(ownAddresses: { [] }, probe: { _, _ in }, descriptionFetch: { _, _ in }, googleWifi: { _ in })
        let swept = NetworkScanner.Device(serviceName: "10.0.0.9", serviceDomain: "local", serviceType: "tcp")
        swept.resolvedIPAddress = "10.0.0.9"
        swept.resolveSettled = true
        swept.sweepAnswer = .refused(port: 80)
        let cast = NetworkScanner.Device(serviceName: "Cast", serviceDomain: "local.", serviceType: "_googlecast._tcp")
        cast.resolvedIPAddress = "10.0.0.9"
        cast.resolveSettled = true
        cast.txtRecords = ["mac": "00:17:6f:01:02:03", "md": "Nest Wifi point"]
        let device = try #require(vm.merge(raw: [swept, cast]).first)
        #expect(device.macAddress == "00:17:6f:01:02:03")
        #expect(device.manufacturer == "PAX Computer Technology(Shenzhen) Ltd.")
        #expect(device.sweepRefusedPorts == [80])
        #expect(device.bonjourServices.map(\.serviceType) == ["_googlecast._tcp"])
    }

    // MARK: - Scan token

    @Test func staleTokenSweepIsIgnored() {
        let (scanner, held) = heldScanner()
        scanner.scanNetwork(duration: 5)
        scanner.cancelScan()
        scanner.scanNetwork(duration: 5)
        defer { scanner.cancelScan() }
        held.completions[0](SweepResult(addresses: ["192.0.2.5"], assumedGateway: nil))
        #expect(!lists(scanner, "192.0.2.5"))
        held.completions[1](SweepResult(addresses: ["192.0.2.6"], assumedGateway: nil))
        #expect(lists(scanner, "192.0.2.6"))
    }

    @Test func cancelInvalidatesPendingSweep() {
        let (scanner, held) = heldScanner()
        scanner.scanNetwork(duration: 5)
        scanner.cancelScan()
        held.completions[0](SweepResult(addresses: ["192.0.2.5"], assumedGateway: nil))
        #expect(!lists(scanner, "192.0.2.5"))
    }

    @Test func newScanDoesNotReplayThePreviousSweep() {
        let (scanner, held) = heldScanner()
        scanner.scanNetwork(duration: 5)
        held.completions[0](SweepResult(addresses: ["192.0.2.5"], assumedGateway: nil))
        #expect(lists(scanner, "192.0.2.5"))
        scanner.cancelScan()
        scanner.scanNetwork(duration: 5)
        defer { scanner.cancelScan() }
        #expect(!lists(scanner, "192.0.2.5"))
    }

    @Test func staleBonjourAppendIsIgnored() {
        let scanner = NetworkScanner()
        scanner.isScanning = true
        let stale = scanner.scanToken
        scanner.cancelScan()
        scanner.appendBrowsedService(name: "Stale Host", type: "_http._tcp.", domain: "local.", token: stale)
        #expect(!scanner.devices.contains { $0.serviceName == "Stale Host" })
        scanner.appendBrowsedService(name: "Live Host", type: "_http._tcp.", domain: "local.", token: scanner.scanToken)
        #expect(scanner.devices.contains { $0.serviceName == "Live Host" })
    }

    private func ssdp(_ ip: String) -> UDPReplies.Reply {
        .init(data: Data("HTTP/1.1 200 OK\r\nLOCATION: http://\(ip)/d.xml\r\nUSN: a\r\n\r\n".utf8), sender: ip, ttl: nil)
    }

    @Test func staleSSDPAppendIsIgnored() async {
        let scanner = NetworkScanner()
        scanner.isScanning = true
        scanner.receiveSSDP(ssdp("192.0.2.7"), token: scanner.scanToken)
        // Cancelled while the append is still queued on the main queue.
        scanner.cancelScan()
        await mainQueueDrained()
        #expect(!lists(scanner, "192.0.2.7"))
        scanner.receiveSSDP(ssdp("192.0.2.8"), token: scanner.scanToken)
        await mainQueueDrained()
        #expect(lists(scanner, "192.0.2.8"))
    }

    // MARK: - Refused connections

    /// A loopback TCP port with nothing listening: bound to learn a free number, then closed.
    private func closedLoopbackPort() throws -> NWEndpoint.Port {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        try #require(fd >= 0)
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0
            }
        }
        try #require(bound)
        return try #require(NWEndpoint.Port(rawValue: UInt16(bigEndian: addr.sin_port)))
    }

    /// Real connections on loopback: 127.0.0.1 refuses the closed port, which is also the sweep's gateway guess here.
    @Test func refusedSweepTargetIsListed() async throws {
        let local = LocalDeviceScanner()
        local.ownAddressesProvider = {
            LocalInterfaces.OwnAddresses(primary: ["127.0.0.1"], all: ["127.0.0.1"],
                                         primarySubnet: Subnet(network: 0x7F000000, prefixLength: 30))
        }
        let port = try closedLoopbackPort()
        let result = await withCheckedContinuation { continuation in
            local.scanLocalSubnet(port: port, timeout: 2) { continuation.resume(returning: $0) }
        }
        withExtendedLifetime(local) {}
        #expect(result.addresses.contains("127.0.0.1"))
        #expect(result.assumedGateway == nil)
        #expect(result.answers["127.0.0.1"] == .refused(port: Int(port.rawValue)))
    }

    @Test func localNetworkDeniedWaitNeverCounts() {
        #expect(!ConnectionRefusal.isRefusal(.posix(.ECONNREFUSED), unsatisfiedReason: .localNetworkDenied))
        #expect(ConnectionRefusal.isRefusal(.posix(.ECONNREFUSED), unsatisfiedReason: .notAvailable))
        #expect(ConnectionRefusal.isRefusal(.posix(.ECONNREFUSED), unsatisfiedReason: nil))
    }

    @Test(arguments: [NWError.posix(.EHOSTDOWN), .posix(.EHOSTUNREACH), .posix(.ENETDOWN), .posix(.ENETUNREACH),
                      .posix(.ETIMEDOUT), .posix(.EPERM), .posix(.ECONNRESET), .dns(-65570)])
    func otherErrorsAreNotRefusals(error: NWError) {
        #expect(!ConnectionRefusal.isRefusal(error, unsatisfiedReason: nil))
    }

    @Test func aResetListsTheAddressAndAnUnreachableOneDoesNot() async {
        #expect(SweepAnswer(.posix(.ECONNRESET), port: 80, unsatisfiedReason: nil) == .reset(port: 80))
        #expect(SweepAnswer(.posix(.ECONNREFUSED), port: 80, unsatisfiedReason: nil) == .refused(port: 80))
        #expect(SweepAnswer(.posix(.ECONNRESET), port: 80, unsatisfiedReason: .localNetworkDenied) == nil)
        for code in [POSIXErrorCode.EHOSTUNREACH, .EHOSTDOWN, .ENETDOWN, .ETIMEDOUT] { #expect(SweepAnswer(.posix(code), port: 80, unsatisfiedReason: nil) == nil) }
        let result = await sweep(answering: ["10.254.254.1": .open(port: 80), "10.254.254.3": .reset(port: 80)])
        #expect(result.addresses.sorted() == ["10.254.254.1", "10.254.254.3"])
    }

    // MARK: - Capture relay

    private let lan = LANIPv4Route(interfaceName: "wifi", address: [192, 168, 1, 20], netmask: [255, 255, 255, 0])

    @Test(arguments: [NWError.posix(.EHOSTDOWN), .posix(.EHOSTUNREACH), .posix(.ENETDOWN), .posix(.ETIMEDOUT), nil])
    func relayStaysSilentForAnUnansweredLANAddress(error: NWError?) {
        #expect(!ConnectionRefusal.relaySendsReset(to: "192.168.1.77", lanRoute: lan, error: error, unsatisfiedReason: nil))
    }

    @Test func relayStaysSilentWhenLocalNetworkIsDenied() {
        #expect(!ConnectionRefusal.relaySendsReset(to: "192.168.1.77", lanRoute: lan, error: .posix(.ECONNREFUSED),
                                                   unsatisfiedReason: .localNetworkDenied))
    }

    @Test func relayPassesOnARealLANRefusal() {
        #expect(ConnectionRefusal.relaySendsReset(to: "192.168.1.77", lanRoute: lan, error: .posix(.ECONNREFUSED),
                                                  unsatisfiedReason: nil))
    }

    @Test func relayResetsOutsideTheLANAsBefore() {
        #expect(ConnectionRefusal.relaySendsReset(to: "192.168.2.77", lanRoute: lan, error: .posix(.EHOSTUNREACH), unsatisfiedReason: nil))
        #expect(ConnectionRefusal.relaySendsReset(to: "93.184.216.34", lanRoute: lan, error: nil, unsatisfiedReason: nil))
        #expect(ConnectionRefusal.relaySendsReset(to: "192.168.1.77", lanRoute: nil, error: .posix(.EHOSTDOWN), unsatisfiedReason: nil))
    }
}
