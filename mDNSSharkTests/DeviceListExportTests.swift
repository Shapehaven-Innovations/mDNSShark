import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("Device list export") struct DeviceListExportTests {
    private func device(_ host: String, _ ip: String, settled: Bool = true, ports: [Int] = []) -> DiscoveredDevice {
        var d = DiscoveredDevice(hostname: host, ipAddress: ip, openPorts: ports, probesSettled: settled, addresses: [ip])
        d.isOnLocalSubnet = true
        return d
    }

    private func entry(_ d: DiscoveredDevice, own: Bool = false, earlier: Bool = false) -> DeviceListExport.Entry {
        DeviceListExport.Entry(device: d, record: nil, isThisPhone: own, portsFromEarlierScan: earlier, ownCIDRs: ["192.168.1.0/24"])
    }

    private func export(_ entries: [DeviceListExport.Entry]) -> DeviceListExport {
        DeviceListExport(entries: entries, network: "192.168.1.0/24", scannedAt: Date(timeIntervalSince1970: 1_800_000_000))
    }

    private func rows(_ entries: DeviceListExport.Entry...) -> [String] {
        export(entries).csv().components(separatedBy: "\r\n").filter { !$0.isEmpty }
    }

    @Test func csvDefusesFormulaInHostName() {
        let lines = rows(entry(device("=HYPERLINK(1)", "192.168.1.30")), entry(device("@SUM(A1)", "192.168.1.31")))
        #expect(lines[0] == DeviceListExport.csvHeader)
        #expect(lines[1].hasPrefix("'=HYPERLINK(1),'=HYPERLINK(1),192.168.1.30,"))
        #expect(lines[2].hasPrefix("'@SUM(A1),'@SUM(A1),"))
    }

    @Test func csvQuotesCommasAndQuotes() {
        var d = device("nas", "192.168.1.30")
        d.manufacturer = "Example, Inc. \"Labs\""
        #expect(rows(entry(d))[1].contains(",\"Example, Inc. \"\"Labs\"\"\","))
    }

    @Test func everyRowHasTheHeadersColumns() {
        let columns = DeviceListExport.csvHeader.components(separatedBy: ",").count
        #expect(columns == 21 && DeviceListExport.csvHeader.hasPrefix("shown_name,host_name,ipv4,ipv6,mac,manufacturer,type,inferred_os,open_ports,ports_note,first_seen,last_seen,saved_name,notes,network_notes,other_macs,"))
        #expect(rows(entry(device("nas", "192.168.1.30", ports: [22, 80])))[1].components(separatedBy: ",").count == columns)
    }

    @Test func exportMarksUnsettledDevicesAsNotProbed() {
        var d = device("nas", "192.168.1.30", settled: false)
        #expect(entry(d).portsNote == "not probed")
        // The sweep's own connection still counts as an open port, as on the detail screen.
        d.sweepOpenPorts = [80]
        #expect(entry(d).openPorts == [80])
        #expect(entry(d).portsNote == "not fully probed")
        #expect(entry(device("nas", "192.168.1.30")).portsNote == "none open")
        #expect(entry(device("nas", "192.168.1.30", ports: [80])).portsNote.isEmpty)
    }

    @Test func refusedAndOtherNetworkDevicesNeverReadAsNoneOpen() {
        var refused = device("matter", "fd00::1")
        refused.probeRefused = true
        #expect(entry(refused).portsNote == "probing refused")
        var away = device("nas", "10.0.5.9")
        away.isOnLocalSubnet = false
        #expect(entry(away).portsNote == "none open")
    }

    @Test func exportMarksCarriedPortsAsEarlierScan() throws {
        let f = LANFixture()
        let raw = [LANFixture.bonjour("192.168.1.30", host: "nas.local.")]
        f.vm.apply(raw: raw)
        f.settle("192.168.1.30", [DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [554], source: .portBanner)])
        #expect(!f.vm.portsAreFromEarlierScan(try #require(f.vm.devices.first)))
        f.vm.resetForNewScan()
        f.vm.apply(raw: raw)
        let row = try #require(f.vm.devices.first { $0.ipAddress == "192.168.1.30" })
        #expect(f.vm.portsAreFromEarlierScan(row))
        let list = f.vm.deviceListExport(inventory: inventory())
        #expect(list.entries.first?.openPorts == [554])
        #expect(list.entries.first?.portsNote == "from earlier scan")
        #expect(list.text().contains("one of the last three scans"))
        f.settle("192.168.1.30")
        #expect(f.vm.deviceListExport(inventory: inventory()).entries.first?.portsNote == "none open")
    }

    private func inventory() -> LANInventory {
        LANInventory(store: LANInventoryStore(fileURL: FileManager.default.temporaryDirectory.appendingPathComponent("list-\(UUID().uuidString)/devices.json")), defaults: .isolated())
    }

    @Test func exportIncludesThisPhone() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.20", host: "phone.local."), LANFixture.bonjour("192.168.1.30", host: "nas.local.")])
        let list = f.vm.deviceListExport(inventory: inventory())
        #expect(list.entries.filter(\.isThisPhone).map(\.ipv4) == [["192.168.1.20"]])
        #expect(list.text().contains("(this phone)"))
        #expect(list.csv().contains(",This phone,,"))
        #expect(list.network == "192.168.1.0/24")
        #expect(list.scannedAt == f.start)
    }

    @Test func exportIncludesOffSubnetDevicesWithNote() {
        var d = device("printer-guest", "10.0.5.9")
        d.isOnLocalSubnet = false
        let e = entry(d)
        #expect(e.portsNote == "none open")
        #expect(e.networkNotes.contains { $0.contains("Outside this phone's network") })
        #expect(export([e]).text().contains("Outside this phone's network"))
    }

    @Test func exportHasBothSavedAndObservedNames() {
        var d = device("tv.local", "192.168.1.60")
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let record = LANRecord(userName: "Den TV", notes: "-wall mount", firstSeen: now, lastSeen: now,
                               identifiers: [LANIdentifier(kind: .host, value: "tv.local", network: LANNetwork(subnet: "192.168.1.0/24"))])
        d.saved = LANSaved(record: record)
        let e = DeviceListExport.Entry(device: d, record: record, isThisPhone: false, portsFromEarlierScan: false, ownCIDRs: [])
        let line = rows(e)[1]
        #expect(line.hasPrefix("Den TV,tv.local,"))
        #expect(line.contains(",Den TV,'-wall mount,"))
        #expect(line.contains("2027-01-15T08:00:00Z"))
        #expect(export([e]).text().contains("Den TV (network name: tv.local)"))
    }

    @Test func textKeepsOneLineForEachDevice() {
        let text = export([entry(device("bad\nname", "192.168.1.30")), entry(device("192.168.1.31", "192.168.1.31"))]).text()
        #expect(text.contains("bad name · 192.168.1.30"))
        // An address that is also the name is not listed twice.
        #expect(!text.contains("192.168.1.31 · 192.168.1.31"))
    }

    @Test func everythingADeviceSentIsExported() throws {
        func fact(_ label: String, _ value: String, _ part: DeviceFact.Part = .other, device: Bool = false) -> DeviceFact? {
            DeviceFact(label: label, value: value, source: .portBanner, port: 80, part: part, isDeviceLabel: device)
        }
        var d = device("nas", "192.168.1.30", ports: [80])
        d.facts = [fact("Title", "=HYPERLINK(1)"), fact("Set-Cookie", "sid=1", .header, device: true), fact("Body", String(repeating: "x", count: 5_000), .page)].compactMap { $0 }
        d.bonjourServices = [BonjourService(serviceType: "_hap._tcp", serviceName: "Den", port: 51, txtRecords: ["md": "B"], changedTXT: ["md": "A"], interfaces: ["en0"])]
        d.certificatesByPort = [443: TLSCertificateSummary(subjectCN: "nvr.example", issuerCN: "Acme CA", sha256: "aa", isSelfSigned: false, serial: "0a")]
        (d.portStates.refused, d.portStates.timedOut, d.sweepRefusedPorts) = ([22], [8080], [23])
        (d.macAddress, d.macs) = ("02:00:00:00:00:01", [SourcedValue(value: "02:00:00:00:00:01", source: .arpTableLookup), SourcedValue(value: "02:00:00:00:00:02", source: .netBIOS)])
        let e = entry(d)
        let line = rows(e)[1]
        #expect(!line.contains(",=") && !line.contains(",\"=") && line.contains("Port 80, Title: =HYPERLINK(1)") && line.contains("02:00:00:00:00:02,22; 23,8080,"))
        #expect(line.contains("_hap._tcp Den port 51: md: B; md (browse): A") && line.contains("443, Issued to: nvr.example; Issued by: Acme CA") && line.contains("Serial: 0a"))

        let object = try #require(try JSONSerialization.jsonObject(with: export([e]).json()) as? [String: Any])
        let json = try #require((object["devices"] as? [[String: Any]])?.first)
        let details = try #require(json["details"] as? [[String: Any]])
        #expect(details.contains { $0["label"] as? String == "Set-Cookie" && $0["value"] as? String == "sid=1" && $0["group"] as? String == "Port 80" && $0["cut"] as? Bool == false })
        #expect(details.contains { $0["label"] as? String == "Body" && $0["cut"] as? Bool == true })
        #expect((json["services"] as? [[String: Any]])?.first?["txt"] as? [String: String] == ["md": "B", "md (browse)": "A"])
        let certificate = (json["certificates"] as? [[String: Any]])?.first
        #expect(certificate?["port"] as? Int == 443 && (certificate?["certificate"] as? [String: Any])?["subjectCN"] as? String == "nvr.example")
        #expect(json["closedPorts"] as? [Int] == [22, 23] && json["silentPorts"] as? [Int] == [8080] && json["otherMACs"] as? [String] == ["02:00:00:00:00:02"])
        #expect(export([e]).text().hasSuffix("The CSV and JSON files also hold what each device sent."))
    }

    @Test func jsonRoundTripsDatesAsISO8601() throws {
        var e = entry(device("nas/=1", "192.168.1.30", ports: [22]))
        e.firstSeen = Date(timeIntervalSince1970: 1_800_000_000)
        let object = try #require(try JSONSerialization.jsonObject(with: export([e]).json()) as? [String: Any])
        #expect(object["scannedAt"] as? String == "2027-01-15T08:00:00Z")
        let device = try #require((object["devices"] as? [[String: Any]])?.first)
        #expect(device["firstSeen"] as? String == "2027-01-15T08:00:00Z")
        // JSON has no formulas, so the name stays exactly as received.
        #expect(device["shownName"] as? String == "nas/=1")
        #expect(device["openPorts"] as? [Int] == [22])
    }
}
