// mDNSShark/Security/SecurityView.swift
import SwiftUI
import WidgetSnapshot

struct SecurityView: View {
    @EnvironmentObject var securityVM: SecurityViewModel
    @EnvironmentObject var captureManager: PacketCaptureManager
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var filter: SecurityFilter = .all
    @State private var byDevice = false
    @State private var opened: OpenFindings?
    @State private var showAdvisory = false
    @State private var export = ExportState()
    @State private var showRefreshSuccess = false

    private var vm: SecurityViewModel { securityVM }

    var body: some View {
        NavigationStack {
            List {
                TabBanners(tab: .security)
                if vm.coverage != nil { summary }
                if let advisory = vm.osAdvisory {
                    Section { OSAdvisoryRow(advisory: advisory) { showAdvisory = true } }
                }
                if let coverage = vm.coverage, coverage.checked > 0 || !vm.onScreenFindings.isEmpty {
                    listMenu
                    findingsSection
                    scopeSection
                } else {
                    ScanEmptyState(symbol: vm.coverage == nil ? "checkmark.shield" : "questionmark.circle",
                                   title: vm.coverage?.emptyTitle ?? FindingTerm.noFindings.label, text: vm.coverage?.text ?? "Run a scan to assess your network.")
                        .clearListRow()
                }
                refreshSection
            }
            .font(.body)
            .listStyle(.insetGrouped)
            .contentMargins(.top, 8, for: .scrollContent)
            .listSectionSpacing(16)
            .titleRow(.security)
            .opensFindings($opened)
            .onLinkArrival { showAdvisory = false }
            .sheet(isPresented: $showAdvisory) {
                if let advisory = vm.osAdvisory { OSAdvisoryDetailsView(advisory: advisory) }
            }
            .task(id: vm.lastRefreshCompletedAt) { await showSuccessBriefly() }
        }
        // On the stack, away from the list's own sheet, so each presentation has its own host.
        .exports(kind: SecurityReportPDF.fileKind, state: $export)
    }

    // MARK: - Subviews

    /// What the counts below rest on: devices, ports, when, and what is new.
    private var summary: some View {
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                if let coverage = vm.coverage { Text(coverage.text).fontWeight(.semibold).accessibilityAddTraits(.isHeader) }
                if let scanned = SecurityListText.scanned(at: vm.scannedAt, new: vm.openFindings.filter(\.isNew).count) {
                    Text(scanned).foregroundStyle(.secondary)
                }
                // Stacked at accessibility sizes, where one count fills the line and may have to shrink.
                let layout = dynamicTypeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4)) : AnyLayout(FlowLayout(spacing: 12))
                layout {
                    ForEach(Severity.worstFirst.filter { !vm.findings($0).isEmpty }, id: \.self) { severity in
                        HStack(spacing: 4) {
                            Circle().fill(severity.color).frame(width: 8, height: 8).accessibilityHidden(true)
                            Text(severity.term.count(vm.findings(severity).count)).foregroundStyle(.secondary)
                                .lineLimit(1).minimumScaleFactor(0.6)
                        }
                    }
                }
                .accessibilityElement(children: .combine)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            ExportButton(label: "Share report", title: "Share report as", formats: ExportFormat.report, state: $export) { shareReport(as: $0) }
        }
        .padding(.horizontal, 4)
        .clearListRow()
    }

    private func shareReport(as format: ExportFormat) {
        let report = vm.report
        if format == .pdf {
            export.share(kind: SecurityReportPDF.fileKind, ext: "pdf") { SecurityReportPDF.data(report) }
        } else {
            export.share(text: report.text)
        }
    }

    /// What is listed and how it is grouped, in the same kind of menu as the order in Devices.
    private var listMenu: some View {
        let text = byDevice ? "\(filter.label), by device" : filter.label
        return Menu {
            Picker("Show", selection: $filter) {
                ForEach(SecurityFilter.allCases) { Text($0.label).tag($0) }
            }
            Picker("Group", selection: $byDevice) {
                Text("By finding").tag(false)
                Text("By device").tag(true)
            }
        } label: {
            Label(text, systemImage: "line.3.horizontal.decrease").tapTarget()
                // The whole line opens the menu, not only the words.
                .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
        }
        .accessibilityLabel("Show: \(text)")
        .padding(.horizontal, 4)
        .clearListRow()
    }

    private var shown: [SecurityFinding] {
        switch filter {
        case .all: return vm.openFindings
        case .only(let severity): return vm.openFindings.filter { $0.severity == severity }
        case .accepted: return vm.acceptedFindings
        }
    }

    /// A finding on one device opens its page; the same one on several, or several on one device, open a list.
    private var findingsSection: some View {
        let shown = shown
        return Section {
            if shown.isEmpty { Text(filter.emptyText(vm.coverage)).foregroundStyle(.secondary) }
            if byDevice {
                ForEach(SecurityViewModel.groupedByDeviceID(shown), id: \.id) { group in
                    Button { opened = OpenFindings(findings: group.findings) } label: { DeviceFindingsRow(findings: group.findings) }
                        .buttonStyle(.plain)
                }
            } else {
                ForEach(SecurityViewModel.groupedByTitle(shown), id: \.title) { group in
                    Button { opened = OpenFindings(findings: group.findings) } label: {
                        FindingRowView(finding: group.findings[0], group: group.findings, showStep: group.findings[0].countsAsWarning)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    /// What the answer covers, apart from what is known about the makers.
    @ViewBuilder private var scopeSection: some View {
        let advisories = SecurityViewModel.groupedByTitle(vm.advisoryFindings)
        if !advisories.isEmpty {
            Section {
                ForEach(advisories, id: \.title) { group in
                    Button { opened = OpenFindings(findings: group.findings) } label: {
                        FindingRowView(finding: group.findings[0], group: group.findings, showStep: false)
                    }
                    .buttonStyle(.plain)
                }
            } footer: {
                Text(SecurityFinding.advisoryNote)
            }
        }
        Section {
            NavigationLink { CheckedPortsView() } label: {
                LabeledContent("Ports checked", value: "\(PortScanner.ports(cameraHint: false).count)")
            }
        }
    }

    private var isCapturing: Bool { captureManager.isCapturing }

    private var refreshSection: some View {
        Section {
            Button { vm.startThreatDataRefresh() } label: {
                HStack(spacing: 8) {
                    // Icon and spinner share one slot, so the row never resizes.
                    ZStack {
                        Image(systemName: "arrow.clockwise").opacity(vm.isRefreshing ? 0 : 1)
                        if vm.isRefreshing { ProgressView().controlSize(.small) }
                    }
                    Text(vm.isRefreshing ? "Refreshing…" : "Refresh CISA Data")
                }
            }
            .disabled(vm.isRefreshing || isCapturing)
            .accessibilityLabel(vm.isRefreshing ? "Refreshing CISA Data" : "Refresh CISA Data")
        } footer: {
            refreshStatus
        }
    }

    /// Two hidden lines hold the space, so swapping between the status and an error never shifts the layout.
    private var refreshStatus: some View {
        ZStack(alignment: .topLeading) {
            Text(" \n ").hidden().accessibilityHidden(true)
            if let message = footerErrorText {
                Text(message).foregroundStyle(AppColors.warningText)
            } else if showRefreshSuccess, let done = vm.lastRefreshCompletedAt {
                Text("Refreshed successfully at \(done.formatted(date: .omitted, time: .shortened))")
                    .foregroundStyle(AppColors.secureText)
            } else if let status = vm.threatDataStatus {
                Text(status.shortSummary())
                    .foregroundStyle(status.summary().isStale ? AppColors.warningText : .secondary)
            }
        }
    }

    /// Shows the success line for 4 s, only for a refresh that just finished and not on reappearance.
    private func showSuccessBriefly() async {
        guard let done = vm.lastRefreshCompletedAt, Date().timeIntervalSince(done) < 4 else {
            showRefreshSuccess = false
            return
        }
        showRefreshSuccess = true
        try? await Task.sleep(for: .seconds(4))
        if !Task.isCancelled { showRefreshSuccess = false }
    }

    private var footerErrorText: String? {
        if isCapturing { return refreshErrorText(.captureActive) }
        return vm.refreshError.map(refreshErrorText)
    }

    private func refreshErrorText(_ reason: ThreatRefreshFailure) -> String {
        switch reason {
        case .captureActive:
            return "Stop packet capture to refresh. Otherwise the download would pass through the capture tunnel."
        case .cancelledByCapture:
            return "Refresh stopped because packet capture started."
        case .network:
            return "Couldn't reach CISA. Check your connection and try again."
        case .unusableData:
            return "CISA returned data mDNSShark couldn't use. Your existing threat data was kept."
        case .saveFailed:
            return "Couldn't save the update. Your existing threat data was kept."
        }
    }
}
