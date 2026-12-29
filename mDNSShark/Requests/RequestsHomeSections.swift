// mDNSShark/Requests/RequestsHomeSections.swift
import SwiftUI

/// What the request editor opens with.
enum RequestOpening: Identifiable {
    case new
    case draft(RequestDraft)
    /// Opens a copy; the saved one changes only through Save.
    case saved(RequestDraft)
    /// Also shows the stored reply.
    case history(HistoryEntry)
    /// Filled in by the app, from a device or a capture; `note` says what could not be taken over.
    case prepared(RequestDraft, note: String?)

    var id: UUID {
        switch self {
        case .new: return RequestEditorModel.blank.id
        case .draft(let request), .saved(let request), .prepared(let request, _): return request.id
        case .history(let entry): return entry.id
        }
    }
}

extension View {
    /// Opens the request editor above this view.
    func requestEditor(_ opening: Binding<RequestOpening?>) -> some View { modifier(RequestEditorPresenter(opening: opening)) }
}

private struct RequestEditorPresenter: ViewModifier {
    @EnvironmentObject private var store: RequestStore
    @EnvironmentObject private var capture: PacketCaptureManager
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    @Binding var opening: RequestOpening?

    func body(content: Content) -> some View {
        content
            .sheet(item: $opening) { opening in
                RequestEditorView(model: RequestEditorModel(store: store, opening: opening, capture: capture,
                                                            blockedAddresses: { [scanVM] in scanVM.paymentTerminalHosts }))
            }
            .onLinkArrival { opening = nil }
    }
}

/// The Requests segment of Devices, as sections for its list.
struct RequestsHomeSections: View {
    @EnvironmentObject private var store: RequestStore
    @ObservedObject private var purchase = PurchaseManager.shared
    let open: (RequestOpening) -> Void
    let showProTools: () -> Void
    @State private var isClearing = false
    @State private var isPasteEmpty = false
    @State private var deleting: UUID?

    private var isEmpty: Bool { store.drafts.isEmpty && store.saved.isEmpty && store.history.isEmpty }

    var body: some View {
        if isEmpty { Section { emptyState } }
        Section {
            Button(action: paste) {
                AdaptiveRow(spacing: 8) {
                    Label("Paste cURL command", systemImage: "doc.on.clipboard").frame(maxWidth: .infinity, alignment: .leading)
                    if !purchase.hasProTools { Text("Pro Tools").font(.footnote).foregroundStyle(.secondary) }
                }
                .frame(minHeight: 28)
            }
            .alert("No cURL command found", isPresented: $isPasteEmpty) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("Copy a complete command that starts with curl, then try again.")
            }
        }
        if !store.drafts.isEmpty {
            Section {
                ForEach(store.drafts) { draft in
                    row(RequestRowModel(request: draft), .draft(draft)) { store.remove(draft: draft.id) }
                }
            } header: { header("Drafts") }
        }
        if !store.saved.isEmpty {
            Section {
                ForEach(store.saved) { request in
                    row(RequestRowModel(request: request), .saved(request), asksFirst: true) { deleting = request.id }
                        .alert("Delete saved request?", isPresented: Binding(get: { deleting == request.id }, set: { if !$0 { deleting = nil } })) {
                            Button("Delete", role: .destructive) { store.remove(saved: request.id) }
                            Button("Cancel", role: .cancel) {}
                        } message: {
                            Text("This cannot be undone.")
                        }
                }
            } header: {
                header(purchase.hasProTools ? "Saved" : "Saved  \(store.saved.count) of \(RequestStore.freeSavedCap)")
            } footer: {
                if !purchase.hasProTools { Text("\(RequestStore.freeSavedCap) saved requests are free. Pro Tools removes the limit.") }
            }
        }
        if !store.history.isEmpty {
            Section {
                ForEach(store.history) { entry in
                    row(RequestRowModel(entry: entry), .history(entry)) { store.remove(entry: entry.id) }
                }
                Button("Clear history", role: .destructive) { isClearing = true }
                    .alert("Clear history?", isPresented: $isClearing) {
                        Button("Clear", role: .destructive) { store.clearHistory() }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text("Drafts and saved requests stay.")
                    }
            } header: { header("Recent") } footer: {
                Text("The last \(RequestStore.historyCap) requests, kept on this device for 7 days.")
            }
        }
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label("No requests yet", systemImage: "paperplane")
        } description: {
            Text("Write a request to a device on your network or to an HTTPS API and read the reply.")
        } actions: {
            Button("New request") { open(.new) }.buttonStyle(.borderedProminent).controlSize(.large)
        }
        .clearListRow()
    }

    private func paste() {
        guard purchase.hasProTools else { return showProTools() }
        guard let parsed = UIPasteboard.general.string.flatMap(CurlCommand.parse) else {
            isPasteEmpty = true
            return
        }
        open(.prepared(parsed.draft, note: parsed.note))
    }

    private func header(_ title: String) -> some View { Text(title).accessibilityAddTraits(.isHeader) }

    private func row(_ model: RequestRowModel, _ opening: RequestOpening, asksFirst: Bool = false, delete: @escaping () -> Void) -> some View {
        Button { open(opening) } label: { RequestRowView(model: model) }
            .buttonStyle(.plain)
            .swipeActions(edge: .trailing) { Button("Delete", systemImage: "trash", role: asksFirst ? nil : .destructive, action: delete).tint(.red) }
    }
}

/// Method, address or name, and one line of detail.
struct RequestRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let model: RequestRowModel

    var body: some View {
        AdaptiveRow(spacing: 12) {
            RequestMethodLabel(method: model.method)
            VStack(alignment: .leading, spacing: 2) {
                title.font(.system(.subheadline, design: model.isAddress ? .monospaced : .default).weight(.semibold)).foregroundStyle(Color.primary)
                    .lineLimit(dynamicTypeSize.isAccessibilitySize ? 4 : 2)
                Text(verbatim: model.detail).font(.footnote).foregroundStyle(.secondary)
                    .lineLimit(dynamicTypeSize.isAccessibilitySize ? 4 : 2)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if !dynamicTypeSize.isAccessibilitySize {
                Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(.tertiary)
            }
        }
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: "\(model.method) \(model.title), \(model.detail)"))
        .accessibilityAddTraits(.isButton)
    }

    private var title: Text {
        Text(verbatim: model.isAddress ? model.title.wrappingAsAddress(longerThan: dynamicTypeSize.isAccessibilitySize ? 8 : 24) : model.title)
    }
}

struct RequestMethodLabel: View {
    let method: String

    var body: some View {
        Text(verbatim: method).font(.system(.subheadline, design: .monospaced).weight(.bold))
            .foregroundStyle(SendConfirmation.safeMethods.contains(method.uppercased()) ? AppColors.infoText : AppColors.warningText)
    }
}
