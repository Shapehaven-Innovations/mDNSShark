// mDNSShark/Analysis/TrafficChart.swift
import Charts
import SwiftUI

/// Received bytes above the line and sent bytes below it, on one scale. Holding a bar shows its time and exact bytes.
struct TrafficChart: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let timeline: CaptureTimeline
    @State private var held: Date?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            let isLarge = dynamicTypeSize.isAccessibilitySize
            let legend = isLarge ? AnyLayout(VStackLayout(alignment: .leading)) : AnyLayout(HStackLayout(spacing: 14))
            legend {
                key("Received", TrafficColor.received)
                key("Sent", TrafficColor.sent)
            }
            Text(verbatim: timeline.text(at: held)).monospacedDigit().foregroundStyle(.secondary)
            chart.frame(height: 150)
            if let start = timeline.start, let end = timeline.end {
                // The middle of the drawn steps; the last step can reach past the end of the capture.
                HStack {
                    Text(verbatim: SiteRowModel.time(start))
                    Spacer()
                    if !isLarge {
                        Text(verbatim: SiteRowModel.time(start + span / 2))
                        Spacer()
                    }
                    Text(verbatim: SiteRowModel.time(end))
                }
                .font(.footnote.monospacedDigit()).foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.5)
            }
        }
        .font(.body)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: "Received and sent bytes over time. \(timeline.text(at: nil))"))
    }

    private var span: TimeInterval { Double(timeline.buckets.count) * timeline.bucketSeconds }

    private var chart: some View {
        let start = timeline.start ?? .distantPast, step = timeline.bucketSeconds
        return Chart {
            ForEach(Array(timeline.buckets.enumerated()), id: \.offset) { index, bucket in
                let left = start + (Double(index) + 0.12) * step, right = start + (Double(index) + 0.88) * step
                let opacity = held == nil || timeline.index(at: held) == index ? 1 : 0.4
                RectangleMark(xStart: .value("From", left), xEnd: .value("To", right), yStart: .value("Zero", 0), yEnd: .value("Received", bucket.received))
                    .foregroundStyle(TrafficColor.received.opacity(opacity))
                RectangleMark(xStart: .value("From", left), xEnd: .value("To", right), yStart: .value("Zero", 0), yEnd: .value("Sent", -bucket.sent))
                    .foregroundStyle(TrafficColor.sent.opacity(opacity))
            }
            RuleMark(y: .value("Zero", 0)).lineStyle(StrokeStyle(lineWidth: 1)).foregroundStyle(Color(.separator))
        }
        .chartXScale(domain: start...(start + max(span, step)))
        .chartXAxis(.hidden)
        .chartYAxis(.hidden)
        .chartXSelection(value: $held)
    }

    private func key(_ name: String, _ color: Color) -> some View {
        HStack(spacing: 5) {
            RoundedRectangle(cornerRadius: 2).fill(color).frame(width: 9, height: 9)
            Text(name)
        }
    }
}

enum TrafficColor {
    static let received = AppColors.info
    static let sent = AppColors.pending
}

extension CaptureTimeline {
    func index(at date: Date?) -> Int? {
        guard let date, let start else { return nil }
        let index = Int((date.timeIntervalSince(start) / bucketSeconds).rounded(.down))
        return buckets.indices.contains(index) ? index : nil
    }

    /// The held step with its exact bytes, or the peak when none is held.
    func text(at date: Date?) -> String {
        guard let index = index(at: date), let from = self.date(ofBucket: index) else { return "Peak \(SiteRowModel.size(peakBytesPerSecond))/s" }
        let step = AnalysisText.duration(bucketSeconds), bucket = buckets[index]
        return "\(SiteRowModel.time(from)), \(step): \(bucket.received.formatted()) bytes received, \(bucket.sent.formatted()) sent"
    }
}

/// A thin bar for a share of the whole, in one or two parts.
struct ShareBar: View {
    var received = 0.0
    var sent = 0.0

    var body: some View {
        GeometryReader { area in
            HStack(spacing: 0) {
                Rectangle().fill(TrafficColor.received).frame(width: area.size.width * received)
                Rectangle().fill(TrafficColor.sent).frame(width: area.size.width * sent)
            }
        }
        .frame(height: 6)
        .background(Color(.tertiarySystemFill))
        .clipShape(RoundedRectangle(cornerRadius: 3))
        .accessibilityHidden(true)
    }
}

/// A name and its amount over a bar.
struct BarRow: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let name: String
    var isAddress = false
    let detail: String
    let bar: ShareBar

    var body: some View {
        let isLarge = dynamicTypeSize.isAccessibilitySize
        let layout = isLarge ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2)) : AnyLayout(HStackLayout(alignment: .firstTextBaseline))
        VStack(alignment: .leading, spacing: 6) {
            layout {
                Text(verbatim: isAddress ? name.wrappingAsAddress(longerThan: isLarge ? 8 : 24) : name)
                    .font(.system(.body, design: isAddress ? .monospaced : .default).weight(.semibold))
                if !isLarge { Spacer() }
                Text(verbatim: detail).font(.body).foregroundStyle(.secondary).layoutPriority(1)
            }
            bar
        }
    }
}
