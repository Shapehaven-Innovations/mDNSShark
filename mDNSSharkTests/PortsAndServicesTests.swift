// mDNSSharkTests/PortsAndServicesTests.swift
import Testing
import Foundation
@testable import mDNSShark

@MainActor
@Suite("The Ports and Services card states only what was observed")
struct PortsAndServicesTests {
    private func device(openPorts: [Int] = [], services: [BonjourService] = [],
                        _ edit: (inout DiscoveredDevice) -> Void = { _ in }) -> DiscoveredDevice {
        var device = DiscoveredDevice(hostname: "host", ipAddress: "192.0.2.10", openPorts: openPorts, bonjourServices: services)
        edit(&device)
        return device
    }

    private func service(_ type: String, port: Int, name: String = "name") -> BonjourService {
        BonjourService(serviceType: type, serviceName: name, port: port)
    }

    @Test func advertisedIsNotOpen() throws {
        let card = PortsAndServices(device: device(services: [service("_airplay._tcp", port: 7000)]))
        let row = try #require(card.rows.first)
        #expect(card.rows.count == 1)
        #expect(row.portText == "7000/tcp")
        #expect(row.serviceTypes == ["_airplay._tcp"])
        #expect(row.stateText == "Port Advertisement")
    }

    @Test func openAndAdvertisedMerge() {
        let card = PortsAndServices(device: device(openPorts: [22], services: [service("_ssh._tcp", port: 22)]))
        #expect(card.rows.map(\.portText) == ["22/tcp"])
        #expect(card.rows.map(\.serviceTypes) == [["_ssh._tcp"]])
        #expect(card.rows.map(\.stateText) == ["Open Port, Port Advertisement"])
    }

    @Test func samePortServicesGrouped() {
        let card = PortsAndServices(device: device(services: [
            service("_ssh._tcp", port: 22, name: "a"), service("_sftp-ssh._tcp", port: 22),
            service("_ssh._tcp", port: 22, name: "b"), service("_sleep-proxy._udp.", port: 22),
        ]))
        #expect(card.rows.map(\.portText) == ["22/tcp", "22/udp"])
        #expect(card.rows.map(\.serviceTypes) == [["_sftp-ssh._tcp", "_ssh._tcp"], ["_sleep-proxy._udp."]])
    }

    @Test func openTCPPortDoesNotMarkTheUDPAdvertisementOpen() {
        let card = PortsAndServices(device: device(openPorts: [53], services: [service("_example._udp", port: 53)]))
        #expect(card.rows.map(\.portText) == ["53/tcp", "53/udp"])
        #expect(card.rows.map(\.stateText) == ["Open Port", "Port Advertisement"])
    }

    @Test func openPortWithoutAdvertisementHasNoName() {
        let card = PortsAndServices(device: device(openPorts: [443, 53]))
        #expect(card.rows.map(\.portText) == ["53/tcp", "443/tcp"])
        #expect(card.rows.allSatisfy { $0.serviceTypes.isEmpty && $0.stateText == "Open Port" })
        #expect(card.notes.isEmpty)
    }

    @Test func sweepConnectShowsOpen() {
        let card = PortsAndServices(device: device { $0.sweepOpenPorts = [80] })
        #expect(card.rows.map(\.portText) == ["80/tcp"])
        #expect(card.rows.map(\.stateText) == ["Open Port"])
    }

    @Test func refusedShowsClosed() {
        let card = PortsAndServices(device: device { $0.sweepRefusedPorts = [80] })
        #expect(card.rows.map(\.portText) == ["80/tcp"])
        #expect(card.rows.map(\.stateText) == ["Closed Port (TCP RST)"])
    }

    @Test func aLaterOpenProbeReplacesTheRefusal() {
        let card = PortsAndServices(device: device(openPorts: [80]) { $0.sweepRefusedPorts = [80] })
        #expect(card.rows.map(\.stateText) == ["Open Port"])
    }

    @Test func refusedAndAdvertisedShowsBoth() {
        let card = PortsAndServices(device: device(services: [service("_http._tcp", port: 80)]) { $0.sweepRefusedPorts = [80] })
        #expect(card.rows.map(\.stateText) == ["Closed Port (TCP RST), Port Advertisement"])
    }

    private func silentGateway(openPorts: [Int] = [], services: [BonjourService] = [],
                               _ edit: (inout DiscoveredDevice) -> Void = { _ in }) -> PortsAndServices {
        PortsAndServices(device: device(openPorts: openPorts, services: services) {
            $0.isAssumedGateway = true
            $0.isDefaultGateway = true
            edit(&$0)
        })
    }

    @Test func assumedGatewayLine() {
        #expect(silentGateway().notes == ["Default Gateway, no response"])
        // Anything heard from it afterwards makes the line untrue.
        #expect(silentGateway(openPorts: [53]).notes.isEmpty)
        #expect(silentGateway(services: [service("_http._tcp", port: 80)]).notes.isEmpty)
        #expect(silentGateway { $0.sweepRefusedPorts = [80] }.notes.isEmpty)
        #expect(silentGateway { $0.heardSSDP = true }.notes == ["SSDP Response"])
    }

    @Test func guessedGatewayIsNotCalledTheDefaultGateway() {
        #expect(silentGateway { $0.isDefaultGateway = nil }.notes.isEmpty)
        #expect(silentGateway { $0.isDefaultGateway = false }.notes.isEmpty)
    }

    @Test func emptyTextOnlyWithoutRowsAndNotes() {
        #expect(PortsAndServices(device: device()).isEmpty)
        #expect(!PortsAndServices(device: device { $0.heardSSDP = true }).isEmpty)
        #expect(!silentGateway().isEmpty)
        #expect(!PortsAndServices(device: device(openPorts: [22])).isEmpty)
    }

    @Test func ssdpResponseLine() {
        #expect(PortsAndServices(device: device { $0.heardSSDP = true }).notes == ["SSDP Response"])
        #expect(PortsAndServices(device: device()).notes.isEmpty)
    }

    @Test func portlessServiceListed() {
        let card = PortsAndServices(device: device(openPorts: [22], services: [
            service("_workstation._tcp", port: 0, name: "a"), service("_workstation._tcp", port: 0, name: "b"),
            service("_device-info._tcp", port: 0),
        ]))
        #expect(card.rows.map(\.portText) == ["22/tcp", nil, nil])
        #expect(card.rows.map(\.serviceTypes) == [[], ["_device-info._tcp"], ["_workstation._tcp"]])
        #expect(card.rows.map(\.stateText) == ["Open Port", "", ""])
        #expect(Set(card.rows.map(\.id)).count == 3)
    }

    // MARK: - From scan rows to the device row

    private func sweepRow(_ ip: String, _ answer: SweepAnswer?, assumed: Bool = false) -> NetworkScanner.Device {
        let row = NetworkScanner.Device(serviceName: ip, serviceDomain: "local", serviceType: "tcp")
        row.resolvedIPAddress = ip
        row.resolveSettled = true
        row.sweepAnswer = answer
        row.isAssumed = assumed
        return row
    }

    @Test func sweepAndSSDPEvidenceReachTheDeviceRows() throws {
        let vm = NetworkScanViewModel(ownAddresses: { [] }, probe: { _, _ in }, descriptionFetch: { _, _ in }, googleWifi: { _ in })
        let ssdp = NetworkScanner.Device(serviceName: "uuid:1", serviceDomain: "ssdp", serviceType: "ssdp")
        ssdp.resolvedIPAddress = "192.0.2.3"
        ssdp.resolveSettled = true
        let rows = vm.merge(raw: [
            sweepRow("192.0.2.1", nil, assumed: true), sweepRow("192.0.2.2", .open(port: 80)),
            sweepRow("192.0.2.3", .refused(port: 80)), ssdp,
        ])
        let byIP = Dictionary(uniqueKeysWithValues: rows.map { ($0.ipAddress, $0) })
        let gateway = try #require(byIP["192.0.2.1"])
        #expect(gateway.isAssumedGateway && gateway.sweepOpenPorts.isEmpty && gateway.sweepRefusedPorts.isEmpty)
        let open = try #require(byIP["192.0.2.2"])
        #expect(open.sweepOpenPorts == [80] && !open.isAssumedGateway && !open.heardSSDP)
        // The sweep connect is shown on the card only; it never becomes a probed open port that Security reads.
        #expect(open.openPorts.isEmpty)
        let refused = try #require(byIP["192.0.2.3"])
        #expect(refused.sweepRefusedPorts == [80] && refused.heardSSDP)
    }

    @Test func equalityNoticesSweepAndSSDPEvidence() {
        let base = device()
        for edit: (inout DiscoveredDevice) -> Void in [
            { $0.sweepOpenPorts = [80] }, { $0.sweepRefusedPorts = [80] }, { $0.heardSSDP = true }, { $0.isAssumedGateway = true },
        ] {
            var changed = base
            edit(&changed)
            #expect(changed != base)
        }
    }
}
