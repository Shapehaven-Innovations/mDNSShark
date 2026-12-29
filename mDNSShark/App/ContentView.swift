// mDNSShark/App/ContentView.swift
import SwiftUI
import StoreKit
import WidgetSnapshot

struct ContentView: View {
    @EnvironmentObject var coordinator: AppCoordinator
    @EnvironmentObject var scanVM: NetworkScanViewModel
    @AppStorage("hasShownOnboarding")   private var hasShownOnboarding: Bool = false
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.requestReview) private var requestReview
    @State private var showSplash = !UIAccessibility.isVoiceOverRunning
    @State private var launchCounted = false

    var body: some View {
        TabView(selection: $coordinator.navigation.selected) {
            ForEach(AppTab.allCases, id: \.self) { tab in
                root(of: tab)
                    .environment(\.linkCount, coordinator.navigation.linkCount(tab))
                    .tabItem { Label(tab.rawValue, systemImage: tab.icon) }
                    .tag(tab)
            }
        }
        .accessibilityHidden(showSplash)
        .overlay {
            if showSplash {
                SplashView {
                    showSplash = false
                    showOnboardingIfNeeded()
                }
            }
        }
        // The one trigger for the Local Network alert: splash gone and app active. It re-fires on every return to the foreground until granted, so the alert is never lost.
        .onChange(of: scenePhase == .active && !showSplash, initial: true) { _, ready in
            if ready {
                // One count per foreground launch, for the rating prompt's new-user threshold.
                if !launchCounted {
                    launchCounted = true
                    ReviewRequestPolicy().noteLaunch()
                }
                scanVM.startLaunchGateIfNeeded(isActive: true)
                coordinator.consumeWidgetScanRequest()
            }
        }
        // Covers the widget intent running after the app is already active.
        .onReceive(NotificationCenter.default.publisher(for: ScanRequestFlag.didStamp).receive(on: DispatchQueue.main)) { _ in
            if scenePhase == .active && !showSplash { coordinator.consumeWidgetScanRequest() }
        }
        // The success is already counted; the check below re-reads that count.
        .onReceive(coordinator.successNoted.receive(on: DispatchQueue.main)) { _ in
            Task { await requestReviewIfAllowed() }
        }
        .onOpenURL { coordinator.open($0) }
        .sheet(isPresented: $coordinator.navigation.showSettings) { SettingsView() }
        .onChange(of: scenePhase) { _, phase in
            coordinator.bluetoothViewModel.scenePhaseChanged(isActive: phase == .active)
            if phase == .active {
                coordinator.requestStore.retryPendingWrites()
                Task { await PurchaseManager.shared.refreshEntitlements() }
                Task { await coordinator.packetCaptureManager.purgeExpiredExchangesIfIdle() }
                let reason = SharedSettings.tlsInterceptorLastError
                coordinator.tlsError = SharedSettings.userFacingTLSDropMessage(reason) ?? ""
            }
        }
        .onAppear {
            // With no splash (VoiceOver) the banner shows right away instead of after the splash.
            if !showSplash { showOnboardingIfNeeded() }
            Task {
                ExportFile.purgeStale(ext: "har")
                await coordinator.packetCaptureManager.purgeExpiredExchangesIfIdle()
                await coordinator.packetCaptureManager.restoreLastCapture()
            }
            let reason = SharedSettings.tlsInterceptorLastError
            coordinator.tlsError = SharedSettings.userFacingTLSDropMessage(reason) ?? ""
        }
    }

    private var canAskForReview: Bool {
        scenePhase == .active && !showSplash && !coordinator.showsOnboarding && !scanVM.isLocalNetworkDenied && !isPresentingModal
    }

    /// True while any sheet, alert or other modal is up (e.g. the paywall or a Settings sheet).
    /// Apple's prompt is not shown over another modal, so the ask must not be recorded then.
    private var isPresentingModal: Bool {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .contains { $0.isKeyWindow && $0.rootViewController?.presentedViewController != nil }
    }

    /// Asks right after a good scan, a completed share or a stopped capture, once enough of them have passed; `ReviewRequestPolicy` holds the rules.
    private func requestReviewIfAllowed() async {
        let policy = ReviewRequestPolicy()
        guard policy.isDueAfterSuccess() else { return }
        // Let the results settle, or the share sheet close, before looking for anything the ask would cover.
        try? await Task.sleep(for: .seconds(1.5))
        guard !Task.isCancelled, canAskForReview else { return }
        let isQuiet = await coordinator.reviewQuietFlags()
        // Checked before the ask is recorded, so a blocked launch uses nothing up.
        guard ReviewAskGuard.shared.mayAsk(iosWarningPresent: coordinator.securityViewModel.osAdvisory != nil) else { return }
        guard policy.consumeRequest(isQuiet: isQuiet) else { return }
        requestReview()
    }

    private func showOnboardingIfNeeded() {
        if !hasShownOnboarding { coordinator.showsOnboarding = true }
    }

    @ViewBuilder
    private func root(of tab: AppTab) -> some View {
        switch tab {
        case .topology: TopologyView()
        case .devices:  DevicesView()
        case .security: SecurityView()
        case .packets:  PacketCaptureView()
        case .analysis: AnalysisView()
        }
    }
}
