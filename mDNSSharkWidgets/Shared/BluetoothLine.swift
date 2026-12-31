import SwiftUI
import WidgetKit
import WidgetSnapshot

/// The Bluetooth counts a widget draws from its model; hidden from VoiceOver because the parent label speaks the clause.
struct BluetoothLine: View {
    enum Style {
        /// Symbol, count, "not assessed" and the age, dropping the age first, then "nearby".
        case securityLine
        /// Symbol and nearby count, with a clock when out of date.
        case inlineCount
    }

    let model: BluetoothIndicatorModel
    let style: Style

    var body: some View {
        content
            .opacity(model.isStale ? 0.6 : 1)
            .accessibilityHidden(true)
    }

    @ViewBuilder private var content: some View {
        switch style {
        case .securityLine:
            ViewThatFits(in: .horizontal) {
                text(model.securityLineText)
                text(model.securityLineTextWithoutAge)
                text(model.securityLineTextCompact)
                pill
            }
        case .inlineCount:
            HStack(spacing: 3) {
                Image(systemName: WidgetCopy.bluetoothSymbol).foregroundStyle(WidgetPalette.secondary)
                Text("\(model.nearby)").monospacedDigit().foregroundStyle(WidgetPalette.text)
                if model.isStale { Image(systemName: "clock").foregroundStyle(WidgetPalette.warning) }
            }
            .font(.system(size: 13, weight: .semibold))
            .lineLimit(1)
        }
    }

    /// A filled capsule with no stroke, so it never reads as the Scan button.
    private var pill: some View {
        ViewThatFits(in: .horizontal) {
            capsule(model.pillText)
            if model.pillText != model.pillCountText { capsule(model.pillCountText) }
            EmptyView()
        }
    }

    private func capsule(_ string: String) -> some View {
        HStack(spacing: 3) {
            Image(systemName: WidgetCopy.bluetoothSymbol)
            Text(string).monospacedDigit()
        }
        .font(.caption2.weight(.semibold))
        .foregroundStyle(WidgetPalette.secondary)
        .lineLimit(1)
        .fixedSize()
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(Capsule().fill(WidgetPalette.scanFill))
    }

    /// A stale line swaps the Bluetooth symbol for an orange clock.
    private func text(_ string: String) -> some View {
        HStack(spacing: 4) {
            if model.isStale {
                Image(systemName: "clock").foregroundStyle(WidgetPalette.warning)
            } else {
                Image(systemName: WidgetCopy.bluetoothSymbol).foregroundStyle(WidgetPalette.secondary)
            }
            Text(string).foregroundStyle(WidgetPalette.secondary)
        }
        .font(.caption2)
        .lineLimit(1)
        .minimumScaleFactor(0.8)
    }
}
