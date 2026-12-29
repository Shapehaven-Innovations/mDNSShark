// mDNSShark/Security/SecurityView.swift
import SwiftUI

struct SecurityView: View {
    @EnvironmentObject var securityVM: SecurityViewModel
    @EnvironmentObject var captureManager: PacketCaptureManager
    /// Section ids the user closed or opened; informational notices start closed.
    @State private var collapsed: Set<String> = [Severity.informational.sectionTitle]
    /// Findings opened to their devices, by section and title.
    @State private var openGroups: Set<String> = []
    @State private var showAdvisory = false
    @State private var export = ExportState()
    @State private var showRefreshSuccess = false

    private var vm: SecurityViewModel { securityVM }

    var body: some View {
        NavigationStack {
            List {
                TabBanners(tab: .security)
                if let advisory = vm.osAdvisory {
                    Section { OSAdvisoryRow(advisory: advisory) { showAdvisory = true } }
                }
                Section { SecurityStatsView(stats: SecurityStats(findings: vm.findings, vulnerableDevices: vm.vulnerableDeviceCount)) }
                if !vm.findings.isEmpty || vm.coverage != nil { controls }
                if vm.onScreenFindings.isEmpty {
                    ScanEmptyState(symbol: vm.coverage?.checked == 0 ? "questionmark.circle" : "checkmark.shield",
                                   title: vm.coverage?.emptyTitle ?? "No findings", text: vm.coverage?.text ?? "Run a scan to assess your network.")
                        .clearListRow()
                } else {
                    findingsContent
                }
                refreshSection
            }
            .listStyle(.insetGrouped)
            .contentMargins(.top, 8, for: .scrollContent)
            .listSectionSpacing(.compact)
            .titleRow(.security)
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

    /// How the findings are grouped, and the report to share.
    private var controls: some View {
        HStack(spacing: 8) {
            if vm.onScreenFindings.isEmpty { Spacer() } else { groupPicker }
            ExportButton(label: "Share report", title: "Share report as", formats: ExportFormat.report, state: $export) { shareReport(as: $0) }
        }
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

    private var groupPicker: some View {
        Picker("Group by", selection: Binding(
            get: { vm.groupMode },
            set: { vm.groupMode = $0 }
        )) {
            ForEach(GroupMode.allCases, id: \.self) { mode in
                Text(mode.rawValue).tag(mode)
            }
        }
        .pickerStyle(.segmented)
    }

    @ViewBuilder
    private var findingsContent: some View {
        switch vm.groupMode {
        case .severity:
            ForEach([Severity.critical, .warning, .informational], id: \.self) { severity in
                let findings = vm.findings(severity)
                if !findings.isEmpty {
                    findingSection(severity.sectionTitle, findings: findings, groupedBySeverity: true)
                }
            }
            if !vm.advisoryFindings.isEmpty {
                findingSection("Vendor advisories", findings: vm.advisoryFindings, groupedBySeverity: true,
                               footer: "Known flaws in products from this maker. Not checked on your device.")
            }
        case .device:
            ForEach(vm.findingsByDevice, id: \.deviceName) { group in
                findingSection(group.deviceName, findings: group.findings, groupedBySeverity: false)
            }
        case .all:
            Section { ForEach(vm.allFindingsSorted) { FindingRowView(finding: $0) } }
        }
    }

    /// A list section whose header opens and closes it.
    private func findingSection(_ title: String, findings: [SecurityFinding], groupedBySeverity: Bool, footer: String? = nil) -> some View {
        let isOpen = !collapsed.contains(title)
        return Section {
            if isOpen {
                if groupedBySeverity { groupedRows(findings, in: title) } else { ForEach(findings) { FindingRowView(finding: $0, showDeviceName: false) } }
            }
        } header: {
            Button {
                withAnimation { if isOpen { collapsed.insert(title) } else { collapsed.remove(title) } }
            } label: {
                HStack {
                    Text(verbatim: "\(title)  \(findings.count)").multilineTextAlignment(.leading)
                    Spacer()
                    Image(systemName: isOpen ? "chevron.up" : "chevron.down").accessibilityHidden(true)
                }
                .tapTarget()
            }
            .buttonStyle(.plain)
            .textCase(nil)
            .font(.subheadline.weight(.semibold))
            .accessibilityLabel("\(title), \(findings.count) \(findings.count == 1 ? "finding" : "findings")")
            .accessibilityValue(isOpen ? "Expanded" : "Collapsed")
            .accessibilityAddTraits(.isHeader)
        } footer: {
            if isOpen, let footer { Text(footer) }
        }
    }

    /// A finding on one device is a plain row; the same one on several is a row that opens to them.
    private func groupedRows(_ findings: [SecurityFinding], in section: String) -> some View {
        ForEach(SecurityViewModel.groupedByTitle(findings), id: \.title) { group in
            if group.findings.count == 1 {
                FindingRowView(finding: group.findings[0], showSeverity: false)
            } else {
                let id = section + group.title
                FindingGroupRow(title: group.title, findings: group.findings, isOpen: openGroups.contains(id)) {
                    withAnimation { if openGroups.remove(id) == nil { openGroups.insert(id) } }
                }
                if openGroups.contains(id) {
                    ForEach(group.findings) { FindingRowView(finding: $0, showSeverity: false, isInGroup: true).padding(.leading, 16) }
                }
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

private extension Severity {
    var sectionTitle: String {
        switch self {
        case .critical:      return "Critical"
        case .warning:       return "Warnings"
        case .informational: return "Informational"
        }
    }
}
