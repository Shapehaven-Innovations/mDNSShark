// mDNSShark/Packets/ExchangeDetailView.swift
import SwiftUI
import HTTPExchange

/// One request and its response: headers and bodies exactly as recorded.
struct ExchangeDetailView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @EnvironmentObject private var coordinator: AppCoordinator
    let row: ExchangeStore.Row
    let store: ExchangeStore
    let actions: ExchangeActions
    @State private var side = HTTPDirection.response
    @State private var bodies: Bodies?

    private struct Bodies: Sendable {
        struct Shown: Sendable {
            var body: BodyPresentation
            var pieces: [String] = []
        }

        var request: Shown?
        var response: Shown?
        var isMissing = false

        init(_ record: HTTPExchangeRecord?) {
            isMissing = record == nil
            let fellBehind = record?.closeReason == .capExceeded
            request = Self.shown(record?.request, fellBehind: fellBehind)
            response = Self.shown(record?.response, fellBehind: fellBehind)
        }

        private static func shown(_ message: HTTPMessageRecord?, fellBehind: Bool) -> Shown? {
            guard let message else { return nil }
            let body = BodyPresentation.make(message: message, fellBehind: fellBehind)
            if case .text(let text) = body.content { return Shown(body: body, pieces: BodyPresentation.pieces(of: text)) }
            return Shown(body: body)
        }
    }

    private var record: HTTPExchangeRecord { row.record }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                summary
                if record.request != nil || record.response != nil {
                    Picker("Show", selection: $side) {
                        Text("Request").tag(HTTPDirection.request)
                        Text("Response").tag(HTTPDirection.response)
                    }
                    .pickerStyle(.segmented)
                    .accessibilityLabel("Request or response")
                    message
                }
            }
            .padding(.horizontal).padding(.vertical, 8)
        }
        .detailScreen(record.request?.method.map { "\($0) \(record.host)" } ?? record.host)
        .toolbar {
            Menu { ExchangeMenu(row: row, actions: actions) } label: { Image(systemName: "ellipsis.circle").tapTarget() }
                .accessibilityLabel("Actions")
        }
        .onAppear { if bodies == nil, record.response == nil { side = .request } }
        .task {
            guard bodies == nil else { return }
            let full = await store.full(row)
            bodies = await Task.detached(priority: .userInitiated) { Bodies(full) }.value
        }
    }

    private var summary: some View {
        CardView {
            VStack(alignment: .leading, spacing: 10) {
                Text(verbatim: (record.url ?? record.host).wrappingAsAddress(longerThan: dynamicTypeSize.isAccessibilitySize ? 8 : 24))
                    .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityLabel(Text(verbatim: record.url ?? record.host))
                    .contextMenu { Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = record.url ?? record.host } }
                Divider()
                DetailRow(label: "Status", value: statusText, valueColor: row.model.tone.color)
                if let method = record.request?.method { DetailRow(label: "Method", value: method) }
                DetailRow(label: "Host", value: record.host, literal: true)
                DetailRow(label: "Destination", value: destination, literal: true)
                if record.request != nil {
                    DetailRow(label: "Certificate", value: record.upstreamVerified ? "Verified by iOS" : "Not verified",
                              valueColor: record.upstreamVerified ? .primary : AppColors.warningText)
                }
                DetailRow(label: "Started", value: record.startedAt.formatted(date: .abbreviated, time: .standard))
                if let duration { DetailRow(label: "Duration", value: duration) }
                DetailRow(label: "Connection", value: "\(record.sessionNumber), request \(record.indexInSession + 1)")
                if row.model.isUnverified {
                    note("The app relayed this private address without checking who it was.")
                }
                if let explanation = record.explanation { note(explanation) }
                if record.request == nil, case .failed = record.closeReason, !BypassRule.covers(record.host, in: SharedSettings.tlsBypassList) {
                    Button("Bypass this host", systemImage: "hand.raised.fill") { actions.bypass(record.host) }
                        .font(.subheadline.weight(.semibold)).buttonStyle(.borderless).frame(minHeight: 44)
                }
                if bodies?.isMissing == true { note("The recording of this request is no longer on this device.") }
            }
        }
    }

    private var statusText: String {
        guard case .response(let status, let reason, _) = record.response?.startLine, !reason.isEmpty else { return row.model.status }
        return "\(status) \(reason)"
    }

    private var destination: String {
        record.destinationIP.contains(":") ? "[\(record.destinationIP)]:\(record.destinationPort)" : "\(record.destinationIP):\(record.destinationPort)"
    }

    private var duration: String? {
        guard let start = record.timing.requestHeadAt, let end = record.timing.responseEndAt ?? record.timing.responseHeadAt, end >= start else { return nil }
        let seconds = end.timeIntervalSince(start)
        return seconds < 1 ? "\(Int((seconds * 1000).rounded())) ms" : "\(seconds.formatted(.number.precision(.fractionLength(1)))) s"
    }

    // MARK: - Request or response

    @ViewBuilder private var message: some View {
        if let shown = side == .request ? record.request : record.response {
            TitledCard(title: "Headers") { headers(shown) }
            TitledCard(title: "Body") { bodyCard(side == .request ? bodies?.request : bodies?.response) }
        } else {
            CardView {
                Text(side == .request ? "No request was recorded." : record.explanation ?? "No response was recorded.")
                    .font(.subheadline).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func headers(_ message: HTTPMessageRecord) -> some View {
        LazyVStack(alignment: .leading, spacing: 10) {
            mono(startLine(message))
            ForEach(Array(message.headers.enumerated()), id: \.offset) { _, field in
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: field.name).font(.footnote).foregroundStyle(.secondary)
                    Text(verbatim: field.value.wrappingWithoutHyphens(longerThan: 8)).font(.subheadline)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(Text(verbatim: "\(field.name), \(field.value)"))
                .contextMenu { Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = field.value } }
            }
        }
    }

    private func startLine(_ message: HTTPMessageRecord) -> String {
        switch message.startLine {
        case .request(let method, let target, let version): return "\(method) \(target) \(version)"
        case .response(let status, let reason, let version): return "\(version) \(status) \(reason)"
        }
    }

    @ViewBuilder private func bodyCard(_ shown: Bodies.Shown?) -> some View {
        if let shown {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(shown.body.notes, id: \.self) { note($0).padding(.bottom, 8) }
                if shown.body.isResponseNotRecorded, !SharedSettings.exchangeResponseBodies {
                    note("Response bodies are off.")
                    Button("Open Response bodies setting", systemImage: "gearshape") { coordinator.navigation.openSettings(at: .responseBodies) }
                        .font(.subheadline.weight(.semibold)).buttonStyle(.borderless).frame(minHeight: 44)
                    note("Applies to the next capture.")
                }
                switch shown.body.content {
                case .none: EmptyView()
                case .text(let text):
                    Button("Copy body", systemImage: "doc.on.doc") {
                        UIPasteboard.general.string = text
                        actions.notice = "Body copied."
                    }
                    .font(.footnote.weight(.semibold)).buttonStyle(.borderless).frame(minHeight: 44)
                    ForEach(Array(shown.pieces.enumerated()), id: \.offset) { _, piece in mono(piece) }
                case .hex(let dump):
                    ScrollView(.horizontal) { Text(verbatim: dump).font(.system(.caption, design: .monospaced)).fixedSize() }
                }
            }
        } else if bodies == nil {
            ProgressView().accessibilityLabel("Loading body")
        } else {
            note("Not available.")
        }
    }

    /// Not selectable, because a selection would copy the invisible break points; press and hold copies the exact text.
    private func mono(_ text: String) -> some View {
        Text(verbatim: text.wrappingWithoutHyphens(longerThan: 8)).font(.system(.caption, design: .monospaced))
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityLabel(Text(verbatim: text))
            .contextMenu { Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = text } }
    }

    private func note(_ text: String) -> some View {
        Text(verbatim: text).font(.footnote).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
}
