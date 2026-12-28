// mDNSShark/App/OnboardingBannerView.swift
import SwiftUI

/// The first-launch note at the top of Devices.
struct OnboardingBannerView: View {
    /// Set when the note is first seen, so a launch that never opens Devices does not use it up.
    @AppStorage("hasShownOnboarding") private var hasShownOnboarding = false
    let onDismiss: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .top) {
                AdaptiveRow(spacing: 8) {
                    Image(systemName: "info.circle.fill").foregroundStyle(AppColors.info).accessibilityHidden(true)
                    // Capped so the app name fits on one line instead of breaking.
                    Text("About mDNSShark").font(.headline).dynamicTypeSize(...DynamicTypeSize.accessibility3)
                }
                .frame(minHeight: 44)
                Spacer(minLength: 0)
                Button { withAnimation { onDismiss() } } label: {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary).tapTarget()
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Close")
            }
            Text("mDNSShark uses **Bonjour** - Apple's implementation of zero-configuration networking (mDNS + DNS-SD) - to automatically discover devices and services on your local network using industry-standard IP protocols. All scanning and security assessment runs entirely on your device. No data is sent to external servers. Devices you name or annotate, and when each device was first and last seen, are saved on this device only and can be deleted in Settings.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .onAppear { hasShownOnboarding = true }
    }
}
