import SwiftUI
import WidgetKit
import WidgetSnapshot

/// Devices Online: the device count from the last scan, its status capsule, a Scan button and, when medium, a ranked bar per device type.
struct DevicesWidget: Widget {
    let kind = WidgetKind.devices

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: SnapshotTimelineProvider()) { entry in
            DevicesWidgetView(entry: entry)
        }
        .configurationDisplayName("Devices Online")
        .description("Devices found by your last scan, with a Scan button.")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}

struct DevicesWidgetView: View {
    let entry: SnapshotEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        content
            .mdnsWidgetBackground()
            .widgetURL(WidgetLink.devicesTab)
            .dynamicTypeSize(...DynamicTypeSize.accessibility1)
    }

    @ViewBuilder private var content: some View {
        switch DevicesWidgetModel.make(entry.result, now: entry.date, isScanRunning: entry.isScanRunning) {
        case .noScan: NoScanView(showsScan: true, isRunning: entry.isScanRunning)
        case .needsUpdate: NeedsUpdateView()
        case .loaded(let model):
            if family == .systemMedium { DevicesMedium(model: model) } else { DevicesSmall(model: model) }
        }
    }
}

private struct DevicesSmall: View {
    let model: DevicesWidgetModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                WidgetMark()
                Spacer(minLength: 4)
                ScanButton(isRunning: model.isScanRunning)
            }
            Spacer(minLength: 6)
            DevicesSummary(model: model, bluetooth: model.bluetooth)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        // No room for accessibility sizes under the count, as in the small Security widget.
        .dynamicTypeSize(...DynamicTypeSize.xLarge)
    }
}

private struct DevicesMedium: View {
    let model: DevicesWidgetModel

    var body: some View {
        HStack(alignment: .top, spacing: 18) {
            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    WidgetMark()
                    Spacer(minLength: 4)
                    ScanButton(isRunning: model.isScanRunning)
                }
                Spacer(minLength: 6)
                DevicesSummary(model: model, bluetooth: model.bluetooth, label: model.mediumAccessibilityLabel)
            }
            .frame(width: 136)
            .frame(maxHeight: .infinity)

            TypeChart(types: model.types, isStale: model.isStale)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .dynamicTypeSize(...DynamicTypeSize.xLarge)
    }
}

/// Hero count, capsule and age caption as one VoiceOver element; the Scan button stays outside it.
private struct DevicesSummary: View {
    let model: DevicesWidgetModel
    let bluetooth: BluetoothIndicatorModel?
    var label: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Group {
                HStack(alignment: .firstTextBaseline, spacing: 5) {
                    Text("\(model.total)")
                        .font(.system(size: 40, weight: .bold))
                        .monospacedDigit()
                        .lineLimit(1)
                        .minimumScaleFactor(0.6)
                        .widgetAccentable()
                    Text(model.unit)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(WidgetPalette.secondary)
                        .lineLimit(1)
                }
                .foregroundStyle(WidgetPalette.text)
                StatusCapsule(segments: model.segments)
                    .padding(.top, 8)
            }
            .opacity(model.isStale ? 0.6 : 1)
            Spacer(minLength: 6)
            HStack(alignment: .lastTextBaseline, spacing: 6) {
                caption
                    .font(.caption2)
                    .foregroundStyle(WidgetPalette.secondary)
                    .minimumScaleFactor(0.8)
                Spacer(minLength: 0)
                if let bluetooth { BluetoothLine(model: bluetooth, style: .inlineCount) }
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label ?? model.accessibilityLabel)
    }

    private var caption: some View {
        VStack(alignment: .leading, spacing: 1) {
            if model.isStale {
                Text("\(Text(Image(systemName: "clock")).foregroundStyle(WidgetPalette.warning)) \(WidgetCopy.outOfDate)").lineLimit(1)
            }
            AgeText(text: model.ageText)
        }
    }
}

#Preview("Devices small", as: .systemSmall) {
    DevicesWidget()
} timeline: {
    WidgetSamples.fresh
    WidgetSamples.stale
    WidgetSamples.running
    WidgetSamples.freshBluetooth
    WidgetSamples.staleBluetooth
    WidgetSamples.empty
}

#Preview("Devices medium", as: .systemMedium) {
    DevicesWidget()
} timeline: {
    WidgetSamples.fresh
    WidgetSamples.tenTypes
    WidgetSamples.fourteenTypes
    WidgetSamples.staleFourteenTypes
    WidgetSamples.running
    WidgetSamples.freshBluetooth
    WidgetSamples.staleBluetooth
    WidgetSamples.empty
}

/// The timeline preview macro takes no modifiers, so the first accessibility size is checked here.
struct DevicesWidgetAX1Previews: PreviewProvider {
    static var previews: some View {
        Group {
            DevicesWidgetView(entry: WidgetSamples.stale)
                .previewContext(WidgetPreviewContext(family: .systemSmall))
                .previewDisplayName("Devices small AX1")
            DevicesWidgetView(entry: WidgetSamples.staleFourteenTypes)
                .previewContext(WidgetPreviewContext(family: .systemMedium))
                .previewDisplayName("Devices medium AX1")
            DevicesWidgetView(entry: WidgetSamples.freshBluetooth)
                .previewContext(WidgetPreviewContext(family: .systemSmall))
                .previewDisplayName("Devices small Bluetooth AX1")
            DevicesWidgetView(entry: WidgetSamples.freshBluetooth)
                .previewContext(WidgetPreviewContext(family: .systemMedium))
                .previewDisplayName("Devices medium Bluetooth AX1")
            ForEach(Array([("stale Bluetooth", WidgetSamples.staleBluetooth), ("both stale", WidgetSamples.bothStaleBluetooth)].enumerated()), id: \.offset) { _, item in
                DevicesWidgetView(entry: item.1)
                    .previewContext(WidgetPreviewContext(family: .systemSmall))
                    .previewDisplayName("Devices small \(item.0) AX1")
                DevicesWidgetView(entry: item.1)
                    .previewContext(WidgetPreviewContext(family: .systemMedium))
                    .previewDisplayName("Devices medium \(item.0) AX1")
            }
        }
        .environment(\.dynamicTypeSize, .accessibility1)
    }
}
