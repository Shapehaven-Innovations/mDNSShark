import AppIntents
import SwiftUI
import WidgetKit
import WidgetSnapshot

/// The Control Center button: opens the app and scans. iOS 17 has no controls, so it is not offered there.
@available(iOS 18.0, *)
struct ScanControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: WidgetKind.scanControl) {
            ControlWidgetButton(action: ScanNowIntent()) {
                Label("Scan Network", systemImage: "arrow.clockwise")
            }
        }
        .displayName("Scan Network")
        .description("Opens mDNSShark and scans your network.")
    }
}
