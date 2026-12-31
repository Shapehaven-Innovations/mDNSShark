// mDNSShark/Security/SecurityView.swift
import SwiftUI
import WidgetSnapshot

struct SecurityView: View {
    @EnvironmentObject var securityVM: SecurityViewModel
    @EnvironmentObject var captureManager: PacketCaptureManager
    @AppStorage(FoldedSections.securityKey) private var folded = FoldedSections.securityDefault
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
                    findingsSections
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
            .listSectionSpacing(.compact)
            .animation(.default, value: folded)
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

    /// What the list below rests on: devices, when, and what is new.
    private var summary: some View {
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                if let coverage = vm.coverage { Text(coverage.text).fontWeight(.semibold).accessibilityAddTraits(.isHeader) }
                if let scanned = SecurityListText.scanned(at: vm.scannedAt, new: vm.openFindings.filter(\.isNew).count) {
                    Text(scanned).foregroundStyle(.secondary)
                }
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

    /// A finding on one device opens its page; the same one on several opens a list.
    @ViewBuilder private var findingsSections: some View {
        if vm.openFindings.isEmpty {
            Section { Text(SecurityListText.empty(vm.coverage)).foregroundStyle(.secondary) }
        }
        ForEach(SecurityListSection.all(open: vm.openFindings, accepted: vm.acceptedFindings)) { section in
            FoldableSection(title: section.title, count: section.groups.count, folded: $folded) { rows(section.groups) }
        }
    }

    private func rows(_ groups: [SecurityListSection.Group]) -> some View {
        ForEach(groups, id: \.title) { group in
            Button { opened = OpenFindings(findings: group.findings) } label: {
                FindingRowView(finding: group.findings[0], group: group.findings)
            }
            .buttonStyle(.plain)
        }
    }

    /// What the answer covers, apart from what is known about the makers.
    @ViewBuilder private var scopeSection: some View {
        let advisories = SecurityViewModel.groupedByTitle(vm.advisoryFindings)
        if !advisories.isEmpty {
            FoldableSection(title: FindingTerm.advisory.plural, count: advisories.count, footer: SecurityFinding.advisoryNote, folded: $folded) { rows(advisories) }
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
