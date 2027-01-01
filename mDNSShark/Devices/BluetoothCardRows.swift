// mDNSShark/Devices/BluetoothCardRows.swift
import Foundation
import DeviceFingerprint

/// The lines of the Bluetooth card. Values are literal; what was not heard for a while says when it was.
enum BluetoothCardRows {
    struct Row: Equatable {
        var label: String
        var value: String
    }

    /// A value heard longer ago than this says when.
    static let oldAfter: TimeInterval = 60

    /// `network` is the device on the network that shares an identity, `maker` finds the owner of a hardware address.
    static func facts(_ p: BLEPeripheral, now: Date, network: String? = nil, maker: (String) -> String? = { _ in nil }) -> [Row] {
        names(p, now) + connections(p) + companies(p, now) + identities(p, now, maker)
            + (network.map { [Row(label: "On this network", value: $0)] } ?? [])
            + services(p.parsed.serviceUUIDs, "Services", p, now) { .service($0) }
            + services(p.parsed.connectedServices, "Services on the connected device", p, now) { .connectedService($0) }
            + services(p.parsed.solicited, "Asks for services", p, now) { .solicited($0) }
            + services(p.parsed.overflow, "Overflow services", p, now) { .overflow($0) }
            + [Row(label: "Connectable", value: aged(p.fields.isConnectable.map { $0 ? "Yes" : "No" } ?? "Unknown", .connectable, p, now))]
            + (p.fields.txPower.map { [Row(label: "TX power", value: aged("\($0) dBm", .txPower, p, now))] } ?? [])
            + notKept(p.allHeard.notKept, isCapped: p.allHeard.isNotKeptCapped)
    }

    /// One group per kind of frame, in the order the frames were decoded.
    static func groups(_ details: [BLEDetail], now: Date) -> [ReceivedDetails.Group<BLEDetail>] {
        var order: [String] = []
        var members: [String: [BLEDetail]] = [:]
        for var detail in details {
            if members[detail.frame] == nil { order.append(detail.frame) }
            detail.value = aged(detail.value, heardAt: detail.heardAt, now)
            members[detail.frame, default: []].append(detail)
        }
        return order.map { ReceivedDetails.group(title: $0, members[$0] ?? []) }
    }

    /// The bytes of every element that has any.
    static func raw(_ p: BLEPeripheral, now: Date) -> [Row] {
        p.allHeard.elements.compactMap { key, heard -> Row? in
            guard let label = rawLabel(key) else { return nil }
            let hex = heard.value.isEmpty ? "(empty)" : HexFormatting.hex(heard.value)
            return Row(label: label, value: aged(hex + (heard.changes > 0 ? ", latest of \(grouped(heard.changes + 1)) values" : ""), heardAt: heard.at, now))
        }
        .sorted { ($0.label, $0.value) < ($1.label, $1.value) }
    }

    private static func rawLabel(_ key: BLEHeardElements.Key) -> String? {
        switch key {
        case let .manufacturer(company, type):
            return String(format: "Manufacturer data 0x%04X", company) + (type.map { String(format: ", type 0x%02X", $0) } ?? "")
        case .shortManufacturerData: return "Manufacturer data without a company"
        case let .serviceData(uuid, shape):
            return "Service data \(uuid)" + (uuid == EddystoneFrame.serviceUUID ? shape.map { ", 0x\($0)" } ?? "" : "")
        default: return nil
        }
    }

    private static func names(_ p: BLEPeripheral, _ now: Date) -> [Row] {
        let names = p.parsed.names
        var rows = [Row(label: "Advertised name", value: names.advertised.map { aged($0, .localName, p, now) } ?? "None")]
        if let name = names.cached, name != names.advertised { rows.append(Row(label: "Name saved by iOS", value: aged(name, .cachedName, p, now))) }
        if let name = names.swiftPair, name != names.advertised { rows.append(Row(label: "Swift Pair name", value: name)) }
        return rows
    }

    private static func connections(_ p: BLEPeripheral) -> [Row] {
        guard let checked = [p.connectedAt, p.systemAt].compactMap({ $0 }).max() else { return [] }
        return [Row(label: "Connection", value: (p.connectionTexts + ["Checked \(checked.formatted(date: .omitted, time: .standard))"]).joined(separator: "\n"))]
    }

    /// What the system says about an audio device or controller.
    static func systemDetails(_ p: BLEPeripheral, maker: (String) -> String?) -> [BLEDetail] {
        p.system.flatMap { connection -> [BLEDetail] in
            let frame = connection.kind == .audio ? "Audio connection" : "Game controller"
            func line(_ label: String, _ value: String?) -> [BLEDetail] { value.map { [BLEDetail(frame: frame, label: label, value: $0, isMain: true)] } ?? [] }
            var lines = line("Profile", connection.portType) + line("Route ID", connection.uid) + line("Product category", connection.productCategory)
            // Printed routes show an address here, which Apple does not document.
            if let start = connection.uid?.prefix(17), start.count(where: { $0 == ":" }) == 5, let address = BLELANLink.globalAddress(String(start)), let owner = maker(address) {
                lines.append(BLEDetail(frame: frame, label: "Maker of the route address", value: "\(owner), the route ID is not documented as an address",
                                       raw: address.uppercased().replacingOccurrences(of: ":", with: " "), basis: .observed, isMain: true))
            }
            return lines
        }
    }

    private static func companies(_ p: BLEPeripheral, _ now: Date) -> [Row] {
        guard !p.parsed.companies.isEmpty else { return [Row(label: "Advertised company", value: "None")] }
        return p.parsed.companies.map { company in
            let heardAt = p.allHeard.elements.compactMap { key, heard -> Date? in
                if case .manufacturer(company.id, _) = key { return heard.at }
                return nil
            }.max()
            return Row(label: "Advertised company", value: aged(companyText(company), heardAt: heardAt, now))
        }
    }

    static func companyText(_ company: BLECompany) -> String {
        let id = String(format: "0x%04X", company.id)
        return company.name.map { "\($0) (\(id))" } ?? "Unknown (\(id))"
    }

    /// The maker may be that of the radio chip, so it stays a line of its own and never names the device.
    private static func identities(_ p: BLEPeripheral, _ now: Date, _ maker: (String) -> String?) -> [Row] {
        p.parsed.frameIdentities.flatMap { identity -> [Row] in
            let value = aged(identity.value, heardAt: heardAt(identity.kind, p), now)
            if identity.kind == .homeKitID { return [Row(label: "HomeKit device ID", value: value)] }
            let owner = BLELANLink.globalAddress(identity.value).flatMap(maker)
            return [Row(label: "Address in its frames", value: value)] + (owner.map { [Row(label: "Maker of the address", value: $0)] } ?? [])
        }
    }

    /// The elements that can carry the identity: HomeKit, or the Ruuvi, Shelly, SwitchBot and Xiaomi frames.
    private static func heardAt(_ kind: BLEFrameIdentity.Kind, _ p: BLEPeripheral) -> Date? {
        p.allHeard.elements.compactMap { key, heard -> Date? in
            switch key {
            case .manufacturer(0x004C, 0x06): return kind == .homeKitID ? heard.at : nil
            case .manufacturer(0x0499, _), .manufacturer(0x0BA9, _), .manufacturer(0x0969, _), .serviceData("FE95", _): return kind == .hardwareAddress ? heard.at : nil
            default: return nil
            }
        }.max()
    }

    private static func services(_ uuids: [String], _ label: String, _ p: BLEPeripheral, _ now: Date, key: (String) -> BLEHeardElements.Key) -> [Row] {
        guard !uuids.isEmpty else { return [] }
        return [Row(label: label, value: uuids.map { uuid in
            aged(p.parsed.serviceNames[uuid].map { "\($0) (\(uuid))" } ?? uuid, key(uuid), p, now)
        }.joined(separator: "\n"))]
    }

    private static func notKept(_ count: Int, isCapped: Bool) -> [Row] {
        count > 0 ? [Row(label: DeviceFact.notKept, value: "\(grouped(count)) \(isCapped ? "or more " : "")older \(count == 1 ? "value" : "values")")] : []
    }

    private static func aged(_ value: String, _ key: BLEHeardElements.Key, _ p: BLEPeripheral, _ now: Date) -> String {
        aged(value, heardAt: p.allHeard.elements[key]?.at, now)
    }

    static func aged(_ value: String, heardAt: Date?, _ now: Date) -> String {
        guard let heardAt, now.timeIntervalSince(heardAt) > oldAfter else { return value }
        return "\(value), last heard \(heardAt.formatted(date: .omitted, time: .standard))"
    }

    /// Said only when the graph leaves readings out.
    static func historyNote(_ history: RSSIRingBuffer) -> String? {
        history.total > history.samples.count ? "Last \(history.samples.count) of \(grouped(history.total)) readings" : nil
    }

    /// "1,310", the same in every region like the rest of the app's English text.
    static func grouped(_ number: Int) -> String { number.formatted(.number.locale(Locale(identifier: "en_US"))) }
}
