// mDNSShark/Packets/ExchangeRowView.swift
import SwiftUI

extension ExchangeRowModel.Tone {
    var color: Color {
        switch self {
        case .good: return AppColors.secureText
        case .caution: return AppColors.warningText
        case .bad: return AppColors.criticalText
        case .neutral: return AppColors.pendingText
        }
    }
}

/// One request with its response in the Packets list.
struct ExchangeRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let model: ExchangeRowModel

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if dynamicTypeSize.isAccessibilitySize {
                HStack(spacing: 12) { method; status }
                address
                FlowLayout(spacing: 12) { time; size; unverified }
            } else {
                HStack(alignment: .firstTextBaseline, spacing: 8) { method; address; Spacer(minLength: 0); time }
                HStack(spacing: 12) { status; size; unverified }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 16).padding(.vertical, 10)
        .contentShape(Rectangle())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: model.accessibilityLabel))
    }

    @ViewBuilder private var method: some View {
        if let method = model.method {
            Text(verbatim: method).font(.footnote.weight(.bold)).foregroundStyle(AppColors.infoText).fixedSize()
        }
    }

    private var address: some View {
        Text(verbatim: model.address.wrappingAsAddress(longerThan: dynamicTypeSize.isAccessibilitySize ? 8 : 24))
            .font(.system(.subheadline, design: .monospaced).weight(.semibold))
            .lineLimit(dynamicTypeSize.isAccessibilitySize ? 4 : 2)
            .multilineTextAlignment(.leading)
    }

    private var status: some View {
        Text(verbatim: model.status).font(.footnote.weight(.semibold)).foregroundStyle(model.tone.color)
    }

    @ViewBuilder private var size: some View {
        if let size = model.size { Text(verbatim: size).font(.footnote.monospacedDigit()).foregroundStyle(.secondary) }
    }

    private var time: some View {
        Text(verbatim: model.time).font(.footnote.monospacedDigit()).foregroundStyle(.secondary).fixedSize()
    }

    @ViewBuilder private var unverified: some View {
        if model.isUnverified {
            Label("not verified", systemImage: "exclamationmark.triangle").font(.footnote).foregroundStyle(AppColors.warningText)
        }
    }
}
