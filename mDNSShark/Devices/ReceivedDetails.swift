// mDNSShark/Devices/ReceivedDetails.swift
import SwiftUI
import DeviceFingerprint

/// The wording around values a device sent. The values themselves are never reworded.
enum ReceivedDetails {
    /// Values by port, then those from discovery protocols in the order they were kept.
    static func ordered(_ facts: [DeviceFact]) -> [DeviceFact] {
        let ported = facts.enumerated().filter { $0.element.port != nil }
            .sorted { ($0.element.port ?? 0, $0.offset) < ($1.element.port ?? 0, $1.offset) }.map(\.element)
        return ported + facts.filter { $0.port == nil }
    }

    /// "Port 80 Server" or "UPnP Model".
    static func label(_ fact: DeviceFact) -> String {
        if let port = fact.port { return "Port \(port) \(fact.label)" }
        return "\(sourceName(fact.source)) \(fact.label)"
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
        case .reverseDNS: return "DNS"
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
                    ForEach(ReceivedDetails.ordered(device.facts), id: \.self) { fact in
                        DetailRow(label: ReceivedDetails.label(fact), value: fact.value, literal: true)
                    }
                }
            }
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
                VStack(alignment: .leading, spacing: 10) { rows(certificate) }
            }
        }
    }

    @ViewBuilder private func rows(_ certificate: TLSCertificateSummary) -> some View {
        let now = Date()
        let expired = ReceivedDetails.isExpired(certificate, now: now)
        DetailRow(label: "Issued to", value: certificate.subjectCN ?? "No common name", literal: true)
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
