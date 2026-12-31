import AppIntents
import SwiftUI
import WidgetKit
import WidgetSnapshot

/// The interactive Scan capsule; its intent hands the scan to the app process, never scanning in the widget.
struct ScanButton: View {
    var isRunning: Bool

    var body: some View {
        Group {
            if #available(iOS 26.0, *), WidgetScanIntentChoice.runsInBackground {
                Button(intent: BackgroundScanIntent()) { label }
                    .accessibilityLabel(WidgetCopy.scanButtonLabel(background: true, isRunning: isRunning))
                    .accessibilityHint("Scans your network without opening the app")
            } else {
                Button(intent: ScanNowIntent()) { label }
                    .accessibilityLabel(WidgetCopy.scanButtonLabel(background: false, isRunning: isRunning))
                    .accessibilityHint("Opens mDNSShark and scans your network")
            }
        }
        .buttonStyle(.plain)
        .invalidatableContent()
        .widgetAccentable()
    }

    private var label: some View {
        HStack(spacing: 5) {
            if isRunning {
                ProgressView().controlSize(.mini).tint(WidgetPalette.text)
            } else {
                Image(systemName: "arrow.clockwise")
            }
            Text(WidgetCopy.scan)
        }
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(WidgetPalette.text)
        .padding(.horizontal, 11)
        .frame(height: 26)
        .background(Capsule().fill(WidgetPalette.scanFill))
        .overlay(Capsule().strokeBorder(WidgetPalette.scanStroke, lineWidth: 0.5))
        .opacity(isRunning ? 0.7 : 1)
    }
}
