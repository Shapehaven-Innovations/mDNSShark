// mDNSShark/App/TabShell.swift
import SwiftUI

/// The notices that can sit at the top of a tab, and which tab shows which.
enum TabShell {
    enum Banner: Hashable {
        case onboarding
        case localNetworkDenied
        case tlsError(String)
    }

    static func banners(for tab: AppTab, localNetworkDenied: Bool, tlsError: String, onboarding: Bool) -> [Banner] {
        var banners: [Banner] = []
        if localNetworkDenied, [.topology, .devices, .security].contains(tab) { banners.append(.localNetworkDenied) }
        if !tlsError.isEmpty, tab == .packets { banners.append(.tlsError(tlsError)) }
        if onboarding, tab == .devices { banners.append(.onboarding) }
        return banners
    }
}

// MARK: - Title row

extension View {
    /// The title row every tab shares: shark, app name, Scan and the gear that opens Settings.
    func titleRow(_ tab: AppTab) -> some View {
        // The title is hidden behind the brand but still names the back button of pushed screens.
        navigationTitle(tab.rawValue)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                BrandItem(tab: tab)
                ToolbarItem(placement: .principal) { Text(verbatim: "").accessibilityHidden(true) }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    ScanButton()
                    SettingsButton()
                }
            }
    }
}

private struct BrandItem: ToolbarContent {
    let tab: AppTab

    var body: some ToolbarContent {
        // iOS 26 draws a glass capsule behind bar items; the brand is not a button, so it gets none.
        if #available(iOS 26.0, *) {
            ToolbarItem(placement: .topBarLeading) { brand }.sharedBackgroundVisibility(.hidden)
        } else {
            ToolbarItem(placement: .topBarLeading) { brand }
        }
    }

    private var brand: some View {
        HStack(spacing: 4) {
            // The artwork has wide clear margins, so it is drawn large and pulled in.
            Image("SharkIcon").resizable().scaledToFit().frame(width: 36, height: 64)
                .fixedSize()
                .padding(.vertical, -12).padding(.horizontal, -4)
            Text("mDNSShark").font(.headline).fixedSize()
        }
        .fixedSize()
        .dynamicTypeSize(...DynamicTypeSize.xLarge)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("mDNSShark, \(tab.rawValue)")
        .accessibilityAddTraits(.isHeader)
    }
}

/// Starts the LAN scan. Its own view, so scan progress redraws only the button.
private struct ScanButton: View {
    @EnvironmentObject private var coordinator: AppCoordinator
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    @EnvironmentObject private var bluetoothVM: BluetoothViewModel

    var body: some View {
        Button { coordinator.startHeaderScan() } label: {
            HStack(spacing: 6) {
                ZStack {
                    Image(systemName: "arrow.clockwise").opacity(scanVM.isScanning ? 0 : 1)
                    if scanVM.isScanning { ProgressView().controlSize(.small) }
                }
                Text("Scan")
            }
            .font(.subheadline.weight(.semibold))
            .dynamicTypeSize(...DynamicTypeSize.xLarge)
            .tapTarget()
        }
        .disabled(scanVM.isScanning || bluetoothVM.isScanning)
        .accessibilityLabel("Scan")
        .accessibilityValue(scanVM.isScanning ? "Scanning" : "")
    }
}

private struct SettingsButton: View {
    @EnvironmentObject private var coordinator: AppCoordinator

    var body: some View {
        Button { coordinator.navigation.showSettings = true } label: {
            Image(systemName: "gearshape").tapTarget()
        }
        .accessibilityLabel("Settings")
    }
}

// MARK: - Banners

/// The banners for one tab. They scroll with the content, so large text never covers the screen.
struct TabBanners: View {
    @EnvironmentObject private var coordinator: AppCoordinator
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    let tab: AppTab

    var body: some View {
        ForEach(TabShell.banners(for: tab, localNetworkDenied: scanVM.isLocalNetworkDenied,
                                 tlsError: coordinator.tlsError, onboarding: coordinator.showsOnboarding), id: \.self) { banner in
            switch banner {
            case .localNetworkDenied: localNetwork
            case .tlsError(let reason): tlsError(reason)
            case .onboarding: OnboardingBannerView { coordinator.showsOnboarding = false }
            }
        }
    }

    private var localNetwork: some View {
        BannerRow(symbol: "wifi.exclamationmark",
                  text: "Local Network access is off, so scans can only find your router. Turn it on in Settings.",
                  buttonTitle: "Open Settings") {
            if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
        }
    }

    /// One line; the recorded reason, word for word, is behind the info button.
    private func tlsError(_ reason: String) -> some View {
        AdaptiveRow(spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: "exclamationmark.shield.fill").foregroundStyle(AppColors.warning).accessibilityHidden(true)
                Text(verbatim: SharedSettings.userFacingTLSDropMessage(reason) ?? reason).fixedSize(horizontal: false, vertical: true)
            }
            .font(.subheadline)
            .frame(maxWidth: .infinity, alignment: .leading)
            HStack(spacing: 0) {
                InfoButton(label: "Technical reason", text: reason, isLiteral: true)
                Button {
                    SharedSettings.tlsInterceptorLastError = ""
                    coordinator.tlsError = ""
                } label: {
                    Image(systemName: "xmark").font(.footnote.weight(.semibold)).foregroundStyle(.secondary).tapTarget()
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Dismiss")
            }
            .padding(.trailing, -12)
        }
    }
}

/// The same banners as cards, for a tab that is not a List.
struct TabBannerCards: View {
    let tab: AppTab

    var body: some View {
        // No container: with no banners this adds nothing to the parent stack, not even its spacing.
        TabBanners(tab: tab)
            .padding(16)
            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
            .padding(.horizontal)
    }
}

/// A warning with one action under it.
struct BannerRow: View {
    let symbol: String
    let text: String
    let buttonTitle: String
    let action: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Label {
                Text(text).font(.subheadline)
            } icon: {
                Image(systemName: symbol).foregroundStyle(AppColors.warning)
            }
            .fixedSize(horizontal: false, vertical: true)
            Button(action: action) { Text(buttonTitle).font(.subheadline.weight(.semibold)).tapTarget() }
                .buttonStyle(.borderless)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
