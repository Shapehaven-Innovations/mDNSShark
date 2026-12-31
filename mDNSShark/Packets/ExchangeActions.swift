// mDNSShark/Packets/ExchangeActions.swift
import SwiftUI
import UniformTypeIdentifiers
import HTTPExchange

/// Copy as cURL, HAR export and Bypass this host, for the list rows, the detail screen and the Export menu.
@MainActor
final class ExchangeActions: ObservableObject {
    @Published var paywall: PaywallContext?
    @Published var notice: String?
    @Published var exportFailed = false
    @Published var openRequest: RequestOpening?
    @Published var harExport: HARExport?

    /// Requests waiting for the choice between a full HAR and metadata only.
    struct HARExport: Identifiable {
        let id = UUID()
        let rows: [ExchangeStore.Row]
        let name: String
    }

    static let harWarning = "A full HAR contains cookies and tokens from the captured apps. Share it only with people you trust."

    nonisolated static let noCommandText = "This request cannot be written as a command."
    static let notShownText = "The share sheet could not open. Try again."

    private let store: ExchangeStore
    private let purchase = PurchaseManager.shared
    private let shared: () -> Void

    /// `shared` runs after a finished share.
    init(store: ExchangeStore, shared: @escaping () -> Void) {
        self.store = store
        self.shared = shared
    }

    func editAndResend(_ row: ExchangeStore.Row) {
        guard purchase.hasAccess else { paywall = .tls; return }
        Task {
            guard let record = await store.full(row), let request = RequestDraft.captured(record) else {
                notice = "The recording of this request is no longer on this device."
                return
            }
            openRequest = .prepared(request.draft, note: request.note)
        }
    }

    func copyCurl(_ row: ExchangeStore.Row) {
        guard purchase.hasToolkit else { paywall = .toolkit; return }
        Task {
            guard let record = await store.full(row), let command = CurlFormatter.command(for: record) else {
                notice = Self.noCommandText
                return
            }
            notice = Self.copyCommand(command)
        }
    }

    /// Returns what to tell the user.
    static func copyCommand(_ command: String) -> String {
        UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: command]], options: clipboardOptions(now: Date()))
        return "Copied. Clears from the clipboard in 60 seconds."
    }

    /// A command holds cookies and tokens, so it stays on this device and expires.
    nonisolated static func clipboardOptions(now: Date) -> [UIPasteboard.OptionsKey: Any] {
        [.localOnly: true, .expirationDate: now.addingTimeInterval(60)]
    }

    func askHAR(_ rows: [ExchangeStore.Row], name: String) {
        guard purchase.hasAccess else { paywall = .tls; return }
        harExport = HARExport(rows: rows, name: name)
    }

    func exportHAR(_ rows: [ExchangeStore.Row], detail: HARDetail, name: String) {
        guard purchase.hasAccess else { paywall = .tls; return }
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        Task {
            guard let file = await store.writeHAR(rows, detail: detail, version: version, kind: Self.fileName(name)) else { exportFailed = true; return }
            switch await SharePresenter.share([file], removing: [file]) {
            case .completed: shared()
            case .notShown: notice = Self.notShownText
            case .cancelled: break
            }
        }
    }

    nonisolated static func bodyText(_ message: HTTPMessageRecord) -> String? {
        guard let body = message.body, !body.isEmpty,
              let decoded = BodyDecoder.decode(body, encoding: message.headerValue("Content-Encoding"), isCut: message.bodyTruncated || !message.complete)
        else { return nil }
        return BodyPresentation.text(decoded, isCut: message.bodyTruncated || !message.complete)
    }

    /// A host comes from the network, so only characters that are safe in a file name stay.
    nonisolated static func fileName(_ host: String) -> String {
        let kept = host.unicodeScalars.filter { $0.isASCII && (CharacterSet.alphanumerics.contains($0) || "-.".unicodeScalars.contains($0)) }
        return String(String.UnicodeScalarView(kept).prefix(80))
    }

    func bypass(_ host: String) {
        SharedSettings.tlsBypassList = BypassRule.adding(host, to: SharedSettings.tlsBypassList)
        notice = "Takes effect for new connections. Edit the list in Settings."
    }
}

/// The same items for a row's press-and-hold menu and the detail screen's Actions button.
struct ExchangeMenu: View {
    let row: ExchangeStore.Row
    let actions: ExchangeActions
    @ObservedObject private var purchase = PurchaseManager.shared

    var body: some View {
        if row.record.request != nil {
            Button(purchase.hasAccess ? "Edit and resend" : PlanName.locked("Edit and resend", by: PlanName.pro), systemImage: "square.and.pencil") { actions.editAndResend(row) }
            Button(purchase.hasToolkit ? "Copy as cURL" : PlanName.locked("Copy as cURL", by: PlanName.toolkit), systemImage: "doc.on.doc") { actions.copyCurl(row) }
            Button(purchase.hasAccess ? "Export as HAR" : PlanName.locked("Export as HAR", by: PlanName.pro), systemImage: "square.and.arrow.up") {
                actions.askHAR([row], name: row.record.host)
            }
        }
        if !BypassRule.covers(row.record.host, in: SharedSettings.tlsBypassList) {
            Button("Bypass this host", systemImage: "hand.raised.fill") { actions.bypass(row.record.host) }
        }
    }
}

/// Shows what `ExchangeActions` asks for, above the list and the pushed detail screen.
struct ExchangeActionsHost: ViewModifier {
    @ObservedObject var actions: ExchangeActions
    /// Exported once the sheet is gone, because the share sheet cannot open over it.
    @State private var chosen: (export: ExchangeActions.HARExport, detail: HARDetail)?

    func body(content: Content) -> some View {
        content
            .noticeToast($actions.notice)
            .sheet(item: $actions.paywall) { PaywallView(purchase: .shared, context: $0) }
            .sheet(item: $actions.harExport, onDismiss: {
                guard let picked = chosen else { return }
                chosen = nil
                actions.exportHAR(picked.export.rows, detail: picked.detail, name: picked.export.name)
            }, content: { export in
                HARExportSheet(count: export.rows.count) { chosen = (export, $0) }
            })
            .alert("Export failed", isPresented: $actions.exportFailed) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("The file could not be written. Check that this device has free storage.")
            }
            .requestEditor($actions.openRequest)
            .onLinkArrival {
                actions.paywall = nil
                actions.harExport = nil
            }
    }
}

/// Full or metadata only, with what a full file gives away behind the info button.
struct HARExportSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let count: Int
    let choose: (HARDetail) -> Void

    static func title(_ count: Int) -> String { "Export \(count) \(count == 1 ? "request" : "requests") as HAR" }

    var body: some View {
        ScrollView {
            VStack(spacing: 8) {
                HStack(spacing: 4) {
                    Text(Self.title(count)).font(.body.weight(.semibold)).multilineTextAlignment(.center).accessibilityAddTraits(.isHeader)
                    InfoButton(label: "About HAR files", text: ExchangeActions.harWarning)
                }
                choice("Full (headers, cookies and bodies)", .full)
                choice("Metadata only", .metadataOnly)
                Button(role: .cancel) { dismiss() } label: { Text("Cancel").font(.body.weight(.semibold)).frame(maxWidth: .infinity, minHeight: 50) }
            }
            .padding(20)
        }
        .scrollBounceBehavior(.basedOnSize)
        .presentationDetents(dynamicTypeSize.isAccessibilitySize ? [.large] : [.height(260)])
        .presentationDragIndicator(.visible)
    }

    private func choice(_ title: String, _ detail: HARDetail) -> some View {
        Button {
            choose(detail)
            dismiss()
        } label: {
            Text(title).frame(maxWidth: .infinity, minHeight: 50).padding(.horizontal, 12)
                .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: Box.corner))
        }
    }
}

/// An info circle that opens a bubble with a short text.
struct InfoButton: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let label: String
    let text: String
    var isLiteral = false
    @State private var isShown = false

    var body: some View {
        Button { isShown = true } label: { Image(systemName: "info.circle").foregroundStyle(AppColors.info).tapTarget() }
            .buttonStyle(.borderless)
            .accessibilityLabel(label)
            .popover(isPresented: $isShown) {
                // A bubble cannot hold accessibility text sizes, so those get a sheet that scrolls.
                if dynamicTypeSize.isAccessibilitySize {
                    ScrollView { words.frame(maxWidth: .infinity, alignment: .leading).padding(20) }
                        .presentationDragIndicator(.visible)
                        .presentationCompactAdaptation(.sheet)
                } else {
                    words.frame(width: 240, alignment: .leading).padding(16).presentationCompactAdaptation(.popover)
                }
            }
    }

    private var words: some View {
        Text(verbatim: text).font(isLiteral ? .footnote.monospaced() : .body).textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
    }
}

extension View {
    /// A short message at the bottom that goes away after three seconds.
    func noticeToast(_ notice: Binding<String?>) -> some View {
        overlay(alignment: .bottom) {
            if let text = notice.wrappedValue {
                Text(text).font(.body.weight(.semibold)).multilineTextAlignment(.center)
                    .padding(.horizontal, 16).padding(.vertical, 10)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: Box.corner))
                    .padding(16)
                    .transition(.opacity)
                    .task(id: text) {
                        AccessibilityNotification.Announcement(text).post()
                        try? await Task.sleep(for: .seconds(3))
                        if !Task.isCancelled { notice.wrappedValue = nil }
                    }
            }
        }
        .animation(.default, value: notice.wrappedValue)
    }
}
