import WidgetKit
import SwiftUI

// Lists every widget this extension ships.
@main
struct MDNSSharkWidgets: WidgetBundle {
    var body: some Widget {
        DevicesWidget()
        SecurityWidget()
        NewDevicesWidget()
        if #available(iOS 18.0, *) { ScanControl() }
    }
}
