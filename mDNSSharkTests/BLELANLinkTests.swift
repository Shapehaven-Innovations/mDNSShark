import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@Suite("Link between a Bluetooth and a network device") struct BLELANLinkTests {
    private let parser = BLEAdvertisementParser()
    private let homeKit: [UInt8] = [0x4C, 0x00, 0x06, 0x31, 0x01, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0x6F, 0x0A, 0x00, 0x01, 0x00, 0x01, 0x02]

    private func row(_ frames: [[UInt8]]) -> BLEPeripheral {
        var set = BLEPeripheralSet(parser: parser)
        let id = UUID()
        for frame in frames {
            let fields = BLEAdvertisementFields(manufacturerData: Data(frame))
            set.ingest(BLESighting(identifier: id, fields: fields, rssi: -60, at: Date()), parsed: parser.parse(fields))
        }
        return set.peripherals[0]
    }
    /// A Shelly frame; the address is sent last byte first.
    private func shelly(_ last: UInt8 = 0x30, first: UInt8 = 0x00) -> [UInt8] { [0xA9, 0x0B, 0x0A, last, 0x53, 0x00, 0x5E, 0x00, first] }
    private func device(_ name: String = "Shelly Plus 1", mac: String? = nil, _ type: String? = nil, _ service: String = "a", id: String? = nil) -> DiscoveredDevice {
        DiscoveredDevice(hostname: name, ipAddress: "192.0.2.10", macAddress: mac,
                         bonjourServices: type.map { [BonjourService(serviceType: $0, serviceName: service, port: 80, txtRecords: id.map { ["id": $0] } ?? [:])] } ?? [])
    }
    private func text(_ p: BLEPeripheral, _ devices: [DiscoveredDevice], others: [BLEPeripheral] = []) -> String? {
        BLELANLink.match(p, peripherals: [p] + others, devices: devices)?.text
    }

    @Test func theSameAddressLinks() {
        let p = row([shelly()])
        #expect(text(p, [device(mac: "00-00-5E-00-53-30"), device("Other", mac: "00:00:5e:00:53:31")]) == "Shelly Plus 1 (same address)")
        var further = device()
        further.macs = [SourcedValue(value: "0:0:5e:0:53:30", source: .arpTableLookup)]
        #expect(text(p, [further]) == "Shelly Plus 1 (same address)")
    }

    @Test func aNearAddressOrAnAmbiguousOneDoesNot() {
        let p = row([shelly()])
        #expect(text(p, [device(mac: "00:00:5E:00:53:31"), device(mac: "00:00:5E:00:53:32")]) == nil)
        #expect(text(p, [device(mac: "00:00:5E:00:53:30"), device("Two", mac: "00:00:5E:00:53:30")]) == nil)
        #expect(text(p, [device(mac: "00:00:5E:00:53:30")], others: [row([shelly()])]) == nil)
        #expect(text(p, []) == nil)
    }

    @Test func aLocalOrHiddenAddressIsNobodys() {
        #expect(text(row([shelly(first: 0x02)]), [device(mac: "02:00:5E:00:53:30")]) == nil)
        #expect(text(row([[0xA9, 0x0B, 0x0A, 0, 0, 0, 0, 0, 0x02]]), [device(mac: "02:00:00:00:00:00")]) == nil)
    }

    @Test func theSameHomeKitIDLinks() {
        let p = row([homeKit])
        for type in ["_hap._tcp", "_hap._udp"] { #expect(text(p, [device("Lamp", type, id: "1a:2b:3c:4d:5e:6f")]) == "Lamp (same HomeKit ID)") }
        #expect(text(p, [device("Lamp", "_airplay._tcp", id: "1a:2b:3c:4d:5e:6f")]) == nil)
        #expect(text(p, [device("Lamp", mac: "1a:2b:3c:4d:5e:6f")]) == nil)
    }

    @Test func twoIdentitiesMustAgree() {
        let p = row([shelly(), homeKit])
        #expect(p.parsed.frameIdentities.count == 2)
        let byAddress = device("X", mac: "00:00:5E:00:53:30"), byID = device("Y", "_hap._tcp", id: "1A:2B:3C:4D:5E:6F")
        #expect(text(p, [byAddress, byID]) == nil)
        #expect(text(p, [byAddress]) == "X (same address)")
        #expect(text(p, [device("X", mac: "00:00:5E:00:53:30", "_hap._tcp", id: "1A:2B:3C:4D:5E:6F")]) == "X (same address)")
    }

    @Test func aShellyIsFoundByTheAddressInItsName() {
        let p = row([shelly()])
        #expect(text(p, [device("Plug", "_shelly._tcp", "shellyplus1-00005e005330")]) == "Plug (same address)")
        #expect(text(p, [device("shellyplus1-00005E005330.local", "_shelly._tcp")]) != nil)
        #expect(text(p, [device("Plug", "_http._tcp", "shellyplus1-00005e005330")]) == nil)
    }

    @Test func onlyAHardwareAddressHasAMaker() {
        func labels(_ frame: [UInt8]) -> [String] { BluetoothCardRows.facts(row([frame]), now: Date(), maker: { _ in "Acme" }).map(\.label) }
        #expect(labels(shelly()).contains("Address in its frames") && labels(shelly()).contains("Maker of the address"))
        #expect(labels(shelly(first: 0x02)).contains("Address in its frames") && !labels(shelly(first: 0x02)).contains("Maker of the address"))
        #expect(labels(homeKit).contains("HomeKit device ID") && !labels(homeKit).contains("Maker of the address"))
    }

    @Test func anAddressOnANFCTagFindsItsDevice() {
        func reasons(_ addresses: [String], _ devices: [DiscoveredDevice], _ rows: [BLEPeripheral] = []) -> [String] {
            BLELANLink.matches(addresses: addresses, peripherals: rows, devices: devices).map { "\($0.name): \($0.reason)" }
        }
        let tag = "00:00:5E:00:53:30", plug = device(mac: "00:00:5e:00:53:30")
        #expect(reasons([tag], [plug, device("Other", mac: "00:00:5e:00:53:31")]) == ["Shelly Plus 1: LAN, same address"])
        #expect(reasons([tag], [plug, device("Two", mac: "00:00:5e:00:53:30")]).isEmpty)
        #expect(reasons([], [plug]).isEmpty)
        // Broadcast and local addresses are nobody's.
        #expect(reasons(["FF:FF:FF:FF:FF:FF", "02:00:5E:00:53:30"], [device(mac: "ff:ff:ff:ff:ff:ff"), device(mac: "02:00:5E:00:53:30")]).isEmpty)
        let p = row([shelly()])
        #expect(reasons([tag], [plug], [p]) == ["Shelly Plus 1: LAN, same address", "\(p.displayName): Bluetooth, same address"])
        #expect(reasons([tag], [], [p, row([shelly()])]).isEmpty)
        var speaker = row([homeKit])
        speaker.system = [SystemConnection(kind: .audio, name: "Speaker", uid: "00:00:5E:00:53:30-tacl")]
        #expect(reasons([tag], [], [speaker]) == ["\(speaker.displayName): Bluetooth, same address as the audio route"])
    }
}
