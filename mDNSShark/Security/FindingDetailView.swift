// mDNSShark/Security/FindingDetailView.swift
import DeviceFingerprint
import SwiftUI

/// One finding on its own page: what it means, its remediation, evidence and what was not verified, and Check again, Accept and Open device.
struct FindingDetailView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @EnvironmentObject private var securityVM: SecurityViewModel
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    /// As it was when the page opened; shown on when the device no longer has it.
    let snapshot: SecurityFinding
    /// False where the page was opened from the device itself.
    var linksToDevice = true

    init(_ finding: SecurityFinding, linksToDevice: Bool = true) {
        snapshot = finding
        self.linksToDevice = linksToDevice
    }

    private var live: SecurityFinding? { securityVM.current(snapshot) }
    private var finding: SecurityFinding { live ?? snapshot }
    private var device: DiscoveredDevice? { scanVM.devices.first { $0.id == snapshot.deviceID } }

    var body: some View {
        List {
            BoxSection {
                VStack(alignment: .leading, spacing: 4) {
                    // The bar cuts a long title at these sizes.
                    if dynamicTypeSize.isAccessibilitySize { Text(verbatim: finding.title).fontWeight(.bold) }
                    Label(finding.statusLabel, systemImage: finding.statusSymbol).foregroundStyle(finding.statusColor).fontWeight(.semibold)
                    Text(verbatim: finding.deviceName).textSelection(.enabled)
                }
                Text(finding.description).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            } footer: {
                if live == nil { Text("Not found any more. This is what the earlier check saw.") }
            }
            actions
            BoxSection("Remediation") {
                ForEach(Array(finding.steps.enumerated()), id: \.offset) { index, step in
                    AdaptiveRow(spacing: 12) {
                        Text(verbatim: "\(index + 1)").foregroundStyle(.secondary).monospacedDigit()
                        Text(verbatim: step.text).fixedSize(horizontal: false, vertical: true)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
            if let weakness = finding.weakness, let url = weakness.url {
                BoxSection("Weakness") {
                    Link(destination: url) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: weakness.label).monospaced().wholeValue()
                            Text(verbatim: weakness.name).foregroundStyle(Color.secondary)
                        }
                        .multilineTextAlignment(.leading)
                    }
                    .boxAction()
                }
            }
            if finding.source != .vendorAdvisory { evidence }
            if !finding.notVerified.isEmpty {
                BoxSection("Not verified") {
                    ForEach(finding.notVerified, id: \.self) { Text(verbatim: $0).fixedSize(horizontal: false, vertical: true) }
                }
            }
            ForEach(finding.cveTiers) { CVETierSection(tier: $0) }
            if let url = finding.referenceURL {
                BoxSection { Link("Open \(url.host() ?? "reference")", destination: url).boxAction() }
            }
        }
        .font(.body)
        .boxList()
        .detailScreen(finding.title)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                ShareLink(item: Self.shareText(finding)).accessibilityLabel("Share finding")
            }
        }
    }

    static func shareText(_ finding: SecurityFinding) -> String {
        (["[\(finding.exportLabel)] \(finding.title)", finding.deviceName] + [finding.vendor.map(SecurityReport.vendorLine)].compactMap { $0 } + SecurityReport.details(finding)).joined(separator: "\n")
    }

    // MARK: - Actions

    @ViewBuilder private var actions: some View {
        let key = finding.acceptKey
        if device != nil || key != nil {
            BoxSection {
                if finding.source == .portRule, let device { RecheckButton(device: device) }
                if finding.isSSH, live != nil, let device, device.deviceType != .paymentTerminal { loginCheck(device) }
                if let methods = finding.loginMethods { SeenRow(label: "Login methods", value: methods) }
                if key != nil, live != nil {
                    if finding.acceptedAt == nil {
                        Button("Accept", systemImage: "checkmark.circle") { securityVM.setAccepted(Date(), for: finding) }.boxAction()
                    } else {
                        Button("Stop accepting", systemImage: "arrow.uturn.backward.circle") { securityVM.setAccepted(nil, for: finding) }.boxAction()
                    }
                }
                if linksToDevice, let device {
                    NavigationLink { DeviceDetailView(device: device) } label: { Label("Open device", systemImage: device.shownIcon) }
                }
            } footer: {
                if key != nil, live != nil { Text(acceptNote) }
                if finding.isSSH, live != nil {
                    Text("Check login methods opens one SSH connection and asks, as user \(SSHLoginMethods.userName), without a password. The device may log it as a failed login.")
                }
            }
        }
    }

    private func loginCheck(_ device: DiscoveredDevice) -> some View {
        let isRunning = securityVM.checkingLogin.contains(device.id)
        return Button {
            Task { if let received = await securityVM.checkLoginMethods(of: device) { scanVM.noteLoginCheck(received, of: device) } }
        } label: {
            HStack {
                Label(isRunning ? "Checking…" : "Check login methods", systemImage: "key")
                Spacer()
                if isRunning { ProgressView() }
            }
        }
        .boxAction()
        .disabled(isRunning)
    }

    private var acceptNote: String {
        if let date = finding.acceptedAt {
            return "Accepted \(date.formatted(date: .abbreviated, time: .shortened)). It is left out of the counts, and reports still list it."
        }
        let base = "Accept it if you run this on purpose. It moves to Accepted and reports still list it."
        return device?.saved?.byAddress == true ? base + " This device is known only by its address, so another device that gets the address is accepted too." : base
    }

    // MARK: - Evidence

    @ViewBuilder private var evidence: some View {
        let port = finding.port
        BoxSection("Evidence") {
            if let device { SeenRow(label: "Address", value: device.ipAddress) }
            if let vendor = finding.vendor { SeenRow(label: "Vendor", value: vendor, splitsList: false) }
            if let port { SeenRow(label: live == nil ? "Port open earlier" : "Open port", value: "\(port)/tcp") }
            if let device, let port {
                let group = ReceivedDetails.groups(device.facts.filter { $0.port == port }).first
                ForEach(group?.main ?? [], id: \.self) { SeenRow(fact: $0) }
                if let group, !group.more.isEmpty {
                    FoldRow(group.moreTitle) { ForEach(group.more, id: \.self) { SeenRow(fact: $0) } }
                }
                if group == nil, live != nil { SeenRow(label: "Answer", value: "Accepted a connection") }
            }
            SeenRow(label: "Found by", value: finding.source.foundBy)
            if let first = finding.firstSeen { SeenRow(label: "On record since", value: first.formatted(date: .abbreviated, time: .shortened)) }
            if let checked = scanVM.recheckedAt[snapshot.deviceID] ?? securityVM.scannedAt {
                SeenRow(label: "Checked", value: checked.formatted(date: .abbreviated, time: .shortened))
            }
        }
    }
}

/// What a tapped row opens, fixed at the tap: accepting a finding or checking again can remove its row while the page is open.
struct OpenFindings: Hashable {
    let findings: [SecurityFinding]

    static func == (a: Self, b: Self) -> Bool { a.findings.map(\.id) == b.findings.map(\.id) }
    func hash(into hasher: inout Hasher) { hasher.combine(findings.map(\.id)) }
}

extension View {
    func opensFindings(_ open: Binding<OpenFindings?>, linksToDevice: Bool = true) -> some View {
        navigationDestination(item: open) { open in
            if open.findings.count == 1 { FindingDetailView(open.findings[0], linksToDevice: linksToDevice) } else { FindingDevicesView(findings: open.findings) }
        }
    }
}

/// Asks one device again without a scan of the whole network.
struct RecheckButton: View {
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    let device: DiscoveredDevice

    var body: some View {
        let isRunning = scanVM.isRechecking(device)
        Button { scanVM.recheck(device) } label: {
            HStack {
                Label(isRunning ? "Checking…" : "Check again", systemImage: "arrow.clockwise")
                Spacer()
                if isRunning { ProgressView() }
            }
        }
        .boxAction()
        .disabled(!scanVM.canRecheck(device))
        if scanVM.silentRechecks.contains(device.id) {
            Text("No port answered. What is shown is from the earlier check.").foregroundStyle(.secondary)
        }
    }
}

/// A label with the literal value under or beside it; the value can be copied.
private struct SeenRow: View {
    let label: String
    let value: String
    /// False for a name such as "Example Co., Ltd.", whose comma does not separate items.
    var splitsList = true

    /// A long list, such as SSH algorithms, gets one line per name, so no name is broken.
    private var items: [String] { splitsList && value.count > 40 ? value.components(separatedBy: ", ") : [] }

    /// Beside a very long value the label would be far out of sight.
    private var isStacked: Bool { items.count > 1 || value.count > ReceivedDetails.longValue }

    @ViewBuilder var body: some View {
        if isStacked { list } else { single }
    }

    private var list: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).foregroundStyle(.secondary)
            ForEach(Array((items.count > 1 ? items : [value]).enumerated()), id: \.offset) { Text(verbatim: $0.element.wrappingWithoutHyphens(longerThan: 24)).monospaced() }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: "\(label), \(value)"))
        .contextMenu { copyButton }
    }

    private var single: some View {
        AdaptiveRow(spacing: 12) {
            Text(label).foregroundStyle(.secondary)
            Text(verbatim: value.wrappingWithoutHyphens(longerThan: 24)).monospaced().frame(maxWidth: .infinity, alignment: .trailing)
                .multilineTextAlignment(.trailing)
                // An address never breaks inside a number.
                .wholeValue(value.count <= 24 && !value.contains(" "))
                .accessibilityLabel(Text(verbatim: value))
        }
        .contextMenu { copyButton }
    }

    private var copyButton: some View { Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = value } }
}

private extension SeenRow {
    /// Only a value the app put together is a list; a header or a page text keeps its commas.
    init(fact: DeviceFact) { self.init(label: fact.label, value: fact.value, splitsList: fact.part == .other) }
}

/// The flaws of one group, each linked to its NVD page.
private struct CVETierSection: View {
    let tier: CVETier
    @State private var showsAll = false

    var body: some View {
        BoxSection {
            ForEach(showsAll ? tier.entries : Array(tier.entries.prefix(8))) { entry in
                if let url = URL(string: "https://nvd.nist.gov/vuln/detail/\(entry.cveID)") {
                    Link(destination: url) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.cveID).monospaced().wholeValue()
                            Text(entry.title).foregroundStyle(Color.secondary)
                        }
                        .multilineTextAlignment(.leading)
                    }
                    .boxAction()
                }
            }
            if !showsAll, tier.entries.count > 8 { Button("Show \(tier.entries.count - 8) more") { showsAll = true }.boxAction() }
        } header: {
            Text(tier.label)
        }
    }
}

/// The same finding on several devices, a maker's advisory and its devices, or all findings of one device.
struct FindingDevicesView: View {
    let findings: [SecurityFinding]
    /// The port tells apart two findings that share a title and a device. One device's vendor, or an advisory's, is already in the title or on its page.
    private func text(_ name: String, _ finding: SecurityFinding) -> some View {
        let vendor = isOneDevice || finding.source == .vendorAdvisory ? nil : finding.vendor
        let second = [vendor, finding.port.map { "port \($0)" }].compactMap { $0 }.joined(separator: " · ")
        return VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: name)
            if !second.isEmpty { Text(verbatim: second).foregroundStyle(.secondary) }
        }
    }

    private var isOneDevice: Bool { Set(findings.map(\.deviceID)).count == 1 }

    var body: some View {
        List {
            BoxSection {
                ForEach(findings) { finding in
                    NavigationLink { FindingDetailView(finding) } label: {
                        if isOneDevice {
                            Label { text(finding.title, finding) } icon: { Image(systemName: finding.statusSymbol).foregroundStyle(finding.statusColor) }
                        } else {
                            Label { text(finding.deviceName, finding) } icon: { Image(systemName: finding.deviceIcon).foregroundStyle(.secondary) }
                        }
                    }
                }
            } footer: {
                if let first = findings.first, !isOneDevice { Text(first.source == .vendorAdvisory ? SecurityFinding.advisoryNote : SecurityViewModel.groupText(findings)) }
            }
        }
        .font(.body)
        .boxList()
        .detailScreen((isOneDevice ? findings.first?.deviceName : findings.first?.title) ?? "Finding")
    }
}

extension SecurityFinding {
    static let advisoryNote = "Known vulnerabilities in products from this maker. Not verified on your device."
}

/// The ports every checked device is asked about, from the scanner's own list.
struct CheckedPortsView: View {
    var body: some View {
        List {
            BoxSection {
                ForEach(PortScanner.ports(cameraHint: false).sorted(), id: \.self) { port in
                    AdaptiveRow {
                        Text(verbatim: String(port)).monospacedDigit()
                        Spacer(minLength: 0)
                        Text(PortScanner.serviceNames[port] ?? "").foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                }
            } footer: {
                Text("TCP ports tried on each device. A device that looks like a camera is also tried on \(CameraPortText.extra).")
            }
        }
        .font(.body)
        .boxList()
        .detailScreen("Ports checked")
    }
}

private enum CameraPortText {
    static let extra = Set(PortScanner.ports(cameraHint: true)).subtracting(PortScanner.ports(cameraHint: false)).sorted().map(String.init).joined(separator: ", ")
}
