// mDNSShark/Devices/ReceivedDetails.swift
import SwiftUI
import DeviceFingerprint

/// A received value that can be folded away with others.
protocol ReceivedItem: Hashable {
    var value: String { get }
    var isMain: Bool { get }
    var isCut: Bool { get }
}

extension DeviceFact: ReceivedItem {}
extension BLEDetail: ReceivedItem {
    var isCut: Bool { false }
}

/// The wording around values a device sent. The values themselves are never reworded.
enum ReceivedDetails {
    /// Longer values are folded, whatever they are.
    static let longValue = 512
    private static let shownWithoutMain = 3

    /// What one port or one protocol answer sent: the main values, and the rest behind a fold.
    struct Group<Item: ReceivedItem>: Identifiable, Equatable {
        let id: String
        var title: String
        var main: [Item]
        var more: [Item]
        /// "Port 80: 14 more, 1 cut".
        var moreTitle: String
    }

    /// Ports ascending, then sources in the order they were kept.
    static func groups(_ facts: [DeviceFact]) -> [Group<DeviceFact>] {
        var order: [DeviceFact.GroupID] = []
        var members: [DeviceFact.GroupID: [DeviceFact]] = [:]
        for fact in facts {
            if members[fact.group] == nil { order.append(fact.group) }
            members[fact.group, default: []].append(fact)
        }
        let ports = order.filter { $0.port != nil }.sorted { ($0.port ?? 0) < ($1.port ?? 0) }
        return (ports + order.filter { $0.port == nil }).map { group(title: title($0), members[$0] ?? []) }
    }

    /// Main values first, the first three when none is main, and a single extra one instead of its fold.
    static func group<Item>(title: String, _ items: [Item]) -> Group<Item> {
        func isLong(_ item: Item) -> Bool { item.value.count > longValue }
        let hasMain = items.contains { $0.isMain && !isLong($0) }
        var main: [Item] = [], more: [Item] = [], longMain: [Item] = []
        for item in items {
            if !isLong(item), hasMain ? item.isMain : main.count < shownWithoutMain { main.append(item) } else if item.isMain { longMain.append(item) } else { more.append(item) }
        }
        more = longMain + more
        if more.count == 1, !isLong(more[0]) { main += more; more = [] }
        let cut = more.count(where: \.isCut)
        return Group(id: title, title: title, main: main, more: more, moreTitle: "\(title): \(more.count) more" + (cut > 0 ? ", \(cut) cut" : ""))
    }

    private static func title(_ id: DeviceFact.GroupID) -> String {
        if let port = id.port { return "Port \(port)" }
        return [id.source.map(sourceName), id.origin].compactMap { $0 }.joined(separator: ", ")
    }

    static func sourceName(_ source: EnrichmentSource) -> String {
        switch source {
        case .ssdpDescription: return "UPnP"
        case .ssdpReply: return "SSDP"
        case .netBIOS: return "NetBIOS"
        case .ubiquitiDiscovery: return "UniFi"
        case .asusDiscovery: return "ASUS"
        case .jnapHnapDiscovery: return "Router"
        case .googleWifiDiscovery: return "Google Wifi"
        case .samsungTV: return "Samsung TV"
        case .arpTableLookup: return "ARP"
        case .ouiLookup: return "Bonjour"
        case .reverseDNS: return "Router DNS"
        case .portBanner: return "Port answer"
        case .ttlGuess: return "TTL"
        }
    }

    /// "Manufacturer (UPnP)" or "System (port 8080)", for a value that differs from the main one.
    static func label(_ field: String, _ value: SourcedValue) -> String {
        "\(field) (\(value.port.map { "port \($0)" } ?? sourceName(value.source)))"
    }

    /// True once this device's probes ran, so an empty card means nothing was sent rather than nothing was asked.
    static func wasProbed(_ device: DiscoveredDevice) -> Bool {
        device.probesSettled && !device.probeRefused
    }

    static func issuer(_ certificate: TLSCertificateSummary) -> String {
        let name = certificate.issuerCN ?? "No common name"
        return certificate.isSelfSigned ? "\(name) (self-signed)" : name
    }

    /// The values of one field of the name it was issued to, nil when it has none.
    static func named(_ label: String, in certificate: TLSCertificateSummary) -> String? {
        let values = certificate.subject(label)
        return values.isEmpty ? nil : values.joined(separator: ", ")
    }

    /// What the card does not show at once.
    static func more(_ c: TLSCertificateSummary) -> [(label: String, value: String)] {
        func rest(_ fields: [TLSCertificateSummary.NameField], without shown: Set<String>, _ prefix: String = "") -> [(label: String, value: String)] {
            let first = fields.firstIndex { $0.label == "Common name" }
            return fields.enumerated().filter { $0.offset != first && !shown.contains($0.element.label) }.map { (prefix + $0.element.label, $0.element.value) }
        }
        let key = [("Serial", c.serial), ("Key", c.publicKey), ("Signature", c.signatureAlgorithm)].compactMap { label, value in value.map { (label: label, value: $0.isEmpty ? "(empty)" : $0) } }
        let extensions = c.extensions.isEmpty ? [] : [(label: "Extensions", value: c.extensions.joined(separator: ", "))]
        return key + rest(c.subject, without: ["Organization", "Unit"]) + rest(c.issuer, without: [], "Issuer: ") + extensions
    }

    /// The card as lines, for an export.
    static func lines(_ c: TLSCertificateSummary) -> [String] {
        let day = ISO8601DateFormatter()
        let first: [(String, String?)] = [("Issued to", c.subjectCN ?? "No common name"), ("Organization", named("Organization", in: c)), ("Unit", named("Unit", in: c)), ("Issued by", issuer(c)),
                     ("Names", c.sans.isEmpty ? nil : c.sans.joined(separator: ", ")), ("Valid from", c.notBefore.map(day.string)), ("Valid until", c.notAfter.map(day.string)),
                     ("SHA-256", c.sha256)]
        return first.compactMap { label, value in value.map { "\(label): \($0)" } } + more(c).map { "\($0.label): \($0.value)" }
            + c.chain.enumerated().flatMap { index, next in lines(next).map { "Chain \(index + 2), \($0)" } }
    }

    static func isExpired(_ certificate: TLSCertificateSummary, now: Date) -> Bool { certificate.notAfter.map { $0 < now } ?? false }

    /// What iOS made of the certificate, nil when it was not checked.
    static func verification(_ certificate: TLSCertificateSummary, now: Date) -> String? {
        switch certificate.verifiedBySystem {
        case true?: return "iOS trusts the issuer of this certificate."
        case false?:
            if isExpired(certificate, now: now) { return "Not verified by iOS: the certificate has expired." }
            if let start = certificate.notBefore, start > now { return "Not verified by iOS: the certificate is not valid yet." }
            return "Not verified by iOS: self-signed or unknown issuer."
        case nil: return nil
        }
    }
}

/// What a saved device last sent, in the groups of the live page.
struct SavedValues: View {
    let values: LANLastObserved

    var body: some View {
        if let system = values.system { DetailRow(label: "System", value: system, literal: true) }
        if let model = values.model { DetailRow(label: "Model", value: model, literal: true) }
        if let ports = values.openPorts {
            DetailRow(label: "Open ports", value: ports.isEmpty ? "None found" : ports.map(String.init).joined(separator: ", "), selectable: true)
        }
        ForEach(ReceivedDetails.groups(values.facts ?? [])) { ReceivedGroup(group: $0) }
        ForEach(loginGroups) { ReceivedGroup(group: $0) }
    }

    /// Which scan the values of the card are from.
    static func origin(_ values: LANLastObserved) -> String {
        guard let checked = values.checkedAt else { return "These are the values from the last scan that heard this device." }
        return "Name, address, manufacturer and type are from the last scan that heard this device. System, model, open ports and the values below them are from the last scan that checked it, "
            + "\(checked.formatted(date: .abbreviated, time: .shortened))."
    }

    private var loginGroups: [ReceivedDetails.Group<DeviceFact>] {
        let date = values.loginCheckedAt.map { ", checked \($0.formatted(date: .abbreviated, time: .shortened))" } ?? ""
        return ReceivedDetails.groups(values.loginFacts ?? []).map { group in
            var group = group
            group.title = "SSH\(date)"
            return group
        }
    }
}

/// What the probes received, as it arrived.
struct ReceivedDetailsCard: View {
    let device: DiscoveredDevice

    var body: some View {
        if !device.facts.isEmpty || (device.certificatesByPort.isEmpty && ReceivedDetails.wasProbed(device)) {
            TitledCard(title: "Details received") {
                VStack(alignment: .leading, spacing: 10) {
                    if device.facts.isEmpty {
                        Text("Nothing beyond the port list was received.").font(.body).foregroundStyle(.secondary)
                    }
                    ForEach(ReceivedDetails.groups(device.facts)) { ReceivedGroup(group: $0) }
                }
            }
        }
    }
}

struct ReceivedGroup<Item: ReceivedItem, Row: View>: View {
    let group: ReceivedDetails.Group<Item>
    @ViewBuilder let row: (Item) -> Row

    var body: some View {
        Text(verbatim: group.title).font(.body.weight(.semibold)).accessibilityAddTraits(.isHeader)
        rows(group.main)
        if !group.more.isEmpty { ReceivedFold(title: group.moreTitle) { rows(group.more) } }
    }

    private func rows(_ items: [Item]) -> some View { ForEach(items, id: \.self, content: row) }
}

extension ReceivedGroup where Item == DeviceFact, Row == DetailRow {
    init(group: ReceivedDetails.Group<DeviceFact>) {
        self.init(group: group) { DetailRow(label: $0.label, value: $0.value, literal: true) }
    }
}

/// Received rows that open on a tap.
struct ReceivedFold<Rows: View>: View {
    let title: String
    @ViewBuilder let rows: Rows

    var body: some View {
        DisclosureGroup {
            LazyVStack(alignment: .leading, spacing: 10) { rows }.padding(.top, 8)
        } label: {
            Text(verbatim: title).font(.body).multilineTextAlignment(.leading)
        }
    }
}

/// The names a certificate lists. Shared hosting certificates can carry hundreds, so the rest open on a tap.
struct CertificateNames: View {
    static let shownFirst = 20
    let names: [String]
    @State private var expanded = false

    static func shown(_ names: [String], expanded: Bool) -> [String] { expanded ? names : Array(names.prefix(shownFirst)) }

    var body: some View {
        DetailRow(label: "Names", value: Self.shown(names, expanded: expanded).joined(separator: ", "), literal: true)
        if names.count > Self.shownFirst {
            Button { expanded.toggle() } label: {
                Text(expanded ? "Show fewer names" : "and \(names.count - Self.shownFirst) more").font(.body)
                    .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(AppColors.infoText)
        }
    }
}

/// One card for each port that showed a certificate.
struct CertificateCards: View {
    let certificates: [Int: TLSCertificateSummary]

    var body: some View {
        ForEach(certificates.sorted { $0.key < $1.key }, id: \.key) { port, certificate in
            TitledCard(title: "Certificate, port \(port)") {
                VStack(alignment: .leading, spacing: 10) {
                    rows(certificate)
                    if !ReceivedDetails.more(certificate).isEmpty || !certificate.chain.isEmpty {
                        DisclosureGroup {
                            // Not lazy: a lazy stack mixes up the rows of the certificates, which are numbered alike.
                            VStack(alignment: .leading, spacing: 10) {
                                more(certificate)
                                ForEach(Array(certificate.chain.enumerated()), id: \.offset) { index, issuer in
                                    Text("Chain \(index + 2)").font(.body.weight(.semibold)).accessibilityAddTraits(.isHeader)
                                    rows(issuer)
                                    more(issuer)
                                }
                            }
                            .padding(.top, 8)
                        } label: {
                            Text("More").font(.body)
                        }
                    }
                }
            }
        }
    }

    private func more(_ certificate: TLSCertificateSummary) -> some View {
        ForEach(Array(ReceivedDetails.more(certificate).enumerated()), id: \.offset) { DetailRow(label: $1.label, value: $1.value, literal: true) }
    }

    @ViewBuilder private func rows(_ certificate: TLSCertificateSummary) -> some View {
        let now = Date()
        let expired = ReceivedDetails.isExpired(certificate, now: now)
        DetailRow(label: "Issued to", value: certificate.subjectCN ?? "No common name", literal: true)
        if let name = ReceivedDetails.named("Organization", in: certificate) { DetailRow(label: "Organization", value: name, literal: true) }
        if let name = ReceivedDetails.named("Unit", in: certificate) { DetailRow(label: "Unit", value: name, literal: true) }
        DetailRow(label: "Issued by", value: ReceivedDetails.issuer(certificate), literal: true)
        if !certificate.sans.isEmpty {
            CertificateNames(names: certificate.sans)
        }
        if let start = certificate.notBefore {
            DetailRow(label: "Valid from", value: start.formatted(date: .abbreviated, time: .omitted))
        }
        if let end = certificate.notAfter {
            let day = end.formatted(date: .abbreviated, time: .omitted)
            DetailRow(label: "Valid until", value: expired ? "\(day) (expired)" : day, valueColor: expired ? AppColors.warningText : .primary)
        }
        DetailRow(label: "SHA-256", value: certificate.sha256, literal: true)
        if let note = ReceivedDetails.verification(certificate, now: now) {
            Text(note).font(.body).foregroundStyle(.secondary)
        }
    }
}
