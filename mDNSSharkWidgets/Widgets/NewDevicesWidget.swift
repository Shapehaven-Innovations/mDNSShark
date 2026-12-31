import SwiftUI
import WidgetKit
import WidgetSnapshot

/// New Devices: what joined the network in the last 24 hours and when a scan last saw it, also after it has left.
struct NewDevicesWidget: Widget {
    let kind = WidgetKind.newDevices

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: SnapshotTimelineProvider(preview: { WidgetSamples.newDevices })) { entry in
            NewDevicesWidgetView(entry: entry)
        }
        .configurationDisplayName("New Devices")
        .description("Devices your scans first found in the last 24 hours, and when each was last seen.")
        .supportedFamilies([.systemSmall, .systemMedium, .accessoryRectangular, .accessoryInline])
    }
}

struct NewDevicesWidgetView: View {
    let entry: SnapshotEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        let state = NewDevicesWidgetModel.make(entry.result, now: entry.date, isScanRunning: entry.isScanRunning)
        Group {
            switch family {
            case .accessoryRectangular, .accessoryInline: accessory(state).mdnsAccessoryBackground()
            default: home(state).mdnsWidgetBackground()
            }
        }
        .widgetURL(WidgetLink.devicesTab)
        .dynamicTypeSize(...DynamicTypeSize.accessibility1)
    }

    @ViewBuilder private func home(_ state: WidgetContentState<NewDevicesWidgetModel>) -> some View {
        switch state {
        case .noScan: NoScanView(showsScan: true, isRunning: entry.isScanRunning)
        case .needsUpdate: NeedsUpdateView()
        case .loaded(let model):
            if family == .systemMedium { NewDevicesMedium(model: model) } else { NewDevicesSmall(model: model) }
        }
    }

    @ViewBuilder private func accessory(_ state: WidgetContentState<NewDevicesWidgetModel>) -> some View {
        switch state {
        case .noScan: Label(WidgetCopy.noScan, systemImage: "questionmark.circle")
        case .needsUpdate: Label(WidgetCopy.updateApp, systemImage: "arrow.down.app")
        case .loaded(let model):
            if family == .accessoryInline {
                Text(model.shortText)
            } else {
                NewDevicesRectangular(model: model)
            }
        }
    }
}

struct NewDevicesSmall: View {
    let model: NewDevicesWidgetModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                WidgetMark()
                Spacer(minLength: 4)
                ScanButton(isRunning: model.isScanRunning)
            }
            Spacer(minLength: 6)
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .firstTextBaseline, spacing: 5) {
                    Text(model.countText)
                        .font(.system(size: 40, weight: .bold))
                        .monospacedDigit()
                        .widgetAccentable()
                    if let unit = model.unit {
                        Text(unit).font(.system(size: 13, weight: .medium)).foregroundStyle(WidgetPalette.secondary)
                    }
                }
                .lineLimit(1)
                .minimumScaleFactor(0.6)
                .opacity(model.isStale ? 0.6 : 1)
                Spacer(minLength: 6)
                if let newest = model.rows.first {
                    Text(verbatim: newest.name)
                        .font(.footnote.weight(.semibold))
                        .privacySensitive()
                    caption("Last seen \(newest.seenText)")
                } else {
                    Text(NewDevicesWidgetModel.title).font(.footnote.weight(.semibold))
                    caption(NewDevicesWidgetModel.period)
                }
            }
            .lineLimit(1)
            .foregroundStyle(WidgetPalette.text)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(model.accessibilityLabel(shown: 1))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .dynamicTypeSize(...DynamicTypeSize.xLarge)
    }

    private func caption(_ text: String) -> some View {
        Text(verbatim: text).font(.caption2).foregroundStyle(WidgetPalette.secondary).minimumScaleFactor(0.8).padding(.top, 2)
    }
}

struct NewDevicesMedium: View {
    let model: NewDevicesWidgetModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                WidgetMark()
                Text(NewDevicesWidgetModel.title)
                if !model.rows.isEmpty { Text(verbatim: model.countText).monospacedDigit().foregroundStyle(WidgetPalette.secondary) }
                Spacer(minLength: 4)
                ScanButton(isRunning: model.isScanRunning)
            }
            .font(.footnote.weight(.semibold))
            .foregroundStyle(WidgetPalette.text)
            .lineLimit(1)
            Spacer(minLength: 3)
            // Fewer rows on small phones and at large text.
            ViewThatFits(in: .vertical) {
                ForEach([3, 2, 1], id: \.self) { list(limit: $0) }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .dynamicTypeSize(...DynamicTypeSize.xLarge)
    }

    private func list(limit: Int) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(model.rows.prefix(limit)) { row in
                Link(destination: row.url) { NewDeviceRowView(row: row) }
            }
            if model.rows.isEmpty {
                Text("None in the last 24 hours").font(.footnote).foregroundStyle(WidgetPalette.text)
                Spacer(minLength: 0)
            }
            SecurityCaption(text: [model.ageText, model.moreText(shown: limit)].compactMap { $0 }.joined(separator: " · "),
                            isStale: model.isStale, textLines: 1)
        }
    }
}

private struct NewDeviceRowView: View {
    let row: NewDeviceRow

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: row.symbol).font(.system(size: 15)).foregroundStyle(WidgetPalette.secondary).frame(width: 22)
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: row.name).font(.footnote.weight(.semibold)).foregroundStyle(WidgetPalette.text)
                if !row.ip.isEmpty { Text(verbatim: row.ip).font(.caption2).foregroundStyle(WidgetPalette.secondary) }
            }
            .privacySensitive()
            Spacer(minLength: 8)
            Text(verbatim: "Seen \(row.seenText)").font(.caption2).foregroundStyle(WidgetPalette.secondary).layoutPriority(1)
        }
        .lineLimit(1)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: row.accessibilityLabel))
    }
}

struct NewDevicesRectangular: View {
    let model: NewDevicesWidgetModel

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            HStack(spacing: 5) {
                if model.isStale {
                    Image(systemName: "clock")
                } else {
                    WifiGlyph().frame(width: 14, height: 11)
                }
                Text(model.shortText).minimumScaleFactor(0.6)
            }
            .font(.headline)
            .widgetAccentable()
            Text(verbatim: model.rows.first?.name ?? NewDevicesWidgetModel.period).privacySensitive(!model.rows.isEmpty)
            Text(verbatim: model.rows.first.map { "Last seen \($0.seenText)" } ?? model.ageText).opacity(0.85)
        }
        .font(.system(size: 13, weight: .semibold))
        .lineLimit(1)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(model.accessibilityLabel(shown: 1))
    }
}

#Preview("New small", as: .systemSmall) { NewDevicesWidget() } timeline: {
    WidgetSamples.newDevices
    WidgetSamples.fresh
    WidgetSamples.empty
}

#Preview("New medium", as: .systemMedium) { NewDevicesWidget() } timeline: {
    WidgetSamples.newDevices
    WidgetSamples.fresh
    WidgetSamples.empty
}

#Preview("New rectangular", as: .accessoryRectangular) { NewDevicesWidget() } timeline: {
    WidgetSamples.newDevices
    WidgetSamples.fresh
}
