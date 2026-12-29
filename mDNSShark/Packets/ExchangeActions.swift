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
        guard purchase.hasProTools else { paywall = .proTools; return }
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
            Button(purchase.hasAccess ? "Edit and resend" : "Edit and resend, TLS plan", systemImage: "square.and.pencil") { actions.editAndResend(row) }
            Button(purchase.hasProTools ? "Copy as cURL" : "Copy as cURL, Pro Tools", systemImage: "doc.on.doc") { actions.copyCurl(row) }
            Button(purchase.hasAccess ? "Export as HAR" : "Export as HAR, TLS plan", systemImage: "square.and.arrow.up") {
                actions.exportHAR([row], detail: .full, name: row.record.host)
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

    func body(content: Content) -> some View {
        content
            .noticeToast($actions.notice)
            .sheet(item: $actions.paywall) { PaywallView(purchase: .shared, context: $0) }
            .alert("Export failed", isPresented: $actions.exportFailed) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("The file could not be written. Check that this device has free storage.")
            }
            .requestEditor($actions.openRequest)
            .onLinkArrival { actions.paywall = nil }
    }
}

extension View {
    /// A short message at the bottom that goes away after three seconds.
    func noticeToast(_ notice: Binding<String?>) -> some View {
        overlay(alignment: .bottom) {
            if let text = notice.wrappedValue {
                Text(text).font(.footnote.weight(.semibold)).multilineTextAlignment(.center)
                    .padding(.horizontal, 16).padding(.vertical, 10)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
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
