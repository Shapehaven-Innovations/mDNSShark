// mDNSShark/Security/SecurityView.swift
import SwiftUI
import WidgetSnapshot

struct SecurityView: View {
    @EnvironmentObject var securityVM: SecurityViewModel
    @EnvironmentObject var captureManager: PacketCaptureManager
    @State private var tab: SecurityTab = .warnings
    @State private var opened: OpenFindings?
    @State private var showAdvisory = false
    @State private var export = ExportState()
    @State private var showRefreshSuccess = false

    private var vm: SecurityViewModel { securityVM }

    var body: some View {
        NavigationStack {
            List {
                TabBanners(tab: .security)
                if vm.coverage != nil { headline }
                if let advisory = vm.osAdvisory {
                    Section { OSAdvisoryRow(advisory: advisory) { showAdvisory = true } }
                }
                if let coverage = vm.coverage, coverage.checked > 0 || !vm.onScreenFindings.isEmpty {
                    tabPicker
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

    /// The answer first: how many critical findings and warnings, and what that rests on.
    private var headline: some View {
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                Text(SecurityHeadline.text(critical: vm.criticalFindings.count, warnings: vm.warningFindings.count, coverage: vm.coverage)).fontWeight(.bold).accessibilityAddTraits(.isHeader)
                if let coverage = vm.coverage { Text(coverage.text).foregroundStyle(.secondary) }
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

    private var tabPicker: some View {
        Picker("Findings", selection: $tab) {
            ForEach(SecurityTab.allCases) { Text("\($0.label) \(findings(in: $0).count)").tag($0) }
        }
        .pickerStyle(.segmented)
        .clearListRow()
    }

    private func findings(in tab: SecurityTab) -> [SecurityFinding] {
        switch tab {
        case .warnings: return vm.vulnerableFindings
        case .info: return vm.informationalFindings
        case .accepted: return vm.acceptedFindings
        }
    }

    /// A finding on one device opens its page; the same one on several opens the list of those devices.
    private var findingsSection: some View {
        let groups = SecurityViewModel.groupedByTitle(findings(in: tab))
        return Section {
            if groups.isEmpty { Text(tab.emptyText).foregroundStyle(.secondary) }
            ForEach(groups, id: \.title) { group in
                Button { opened = OpenFindings(findings: group.findings) } label: {
                    FindingRowView(finding: group.findings[0], deviceCount: group.findings.count, showStep: tab == .warnings)
                }
                .buttonStyle(.plain)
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
                        FindingRowView(finding: group.findings[0], deviceCount: group.findings.count, showStep: false)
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

enum SecurityTab: CaseIterable, Identifiable {
    case warnings, info, accepted
    var id: Self { self }

    var label: String {
        switch self {
        case .warnings: return FindingTerm.warning.plural
        case .info: return FindingTerm.informational.plural
        case .accepted: return FindingTerm.accepted.plural
        }
    }

    var emptyText: String {
        switch self {
        case .warnings: return "\(FindingTerm.noWarnings.label) on the checked ports."
        case .info: return "No \(FindingTerm.informational.word) findings."
        case .accepted: return "Findings you accept are listed here."
        }
    }
}

enum SecurityHeadline {
    /// Never says all is fine when nothing was checked.
    static func text(critical: Int, warnings: Int, coverage: ScanCoverage?) -> String {
        let parts = [critical > 0 ? FindingTerm.critical.count(critical) : nil, warnings > 0 ? FindingTerm.warning.count(warnings) : nil].compactMap { $0 }
        if !parts.isEmpty { return parts.joined(separator: ", ") }
        return coverage.map { $0.checked == 0 ? $0.emptyTitle : FindingTerm.noWarnings.label } ?? FindingTerm.noFindings.label
    }
}
