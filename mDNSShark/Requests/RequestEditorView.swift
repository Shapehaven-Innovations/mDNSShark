// mDNSShark/Requests/RequestEditorView.swift
import SwiftUI

/// Writes one request, sends it and shows the reply below it. Closing keeps the request.
struct RequestEditorView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @EnvironmentObject private var captureManager: PacketCaptureManager
    @StateObject private var model: RequestEditorModel
    @State private var isNamingMethod = false
    @State private var typedMethod = ""
    @State private var export = ExportState()
    @State private var isNaming = false
    @State private var typedName = ""
    @State private var notice: String?
    @State private var isReplacing = false
    @ObservedObject private var purchase = PurchaseManager.shared

    private static let methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    private static let responseID = "response"

    init(model: @autoclosure @escaping () -> RequestEditorModel) { _model = StateObject(wrappedValue: model()) }

    var body: some View {
        NavigationStack {
            ScrollViewReader { proxy in
                List {
                    requestSection
                    querySection
                    headerSection
                    bodySection
                    reply
                }
                .boxList()
                .scrollDismissesKeyboard(.interactively)
                .onChange(of: model.phase) { _, phase in
                    guard phase != .idle || model.result != nil, model.problem == nil else { return }
                    withAnimation { proxy.scrollTo(Self.responseID, anchor: .top) }
                }
                .onChange(of: model.result?.id) { announceResult() }
                .onChange(of: model.problem) { _, problem in
                    guard let problem else { return }
                    AccessibilityNotification.Announcement(problem.text).post()
                    withAnimation { proxy.scrollTo(problem.headerID.map(AnyHashable.init) ?? AnyHashable("request"), anchor: .center) }
                }
            }
            .navigationTitle("Request")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { toolbar }
        }
        .alert("Send request?", isPresented: Binding(get: { model.confirming != nil }, set: { if !$0 { model.confirming = nil } }),
               presenting: model.confirming) { confirmation in
            Button("Send") { model.confirmSend(confirmation) }
            Button("Cancel", role: .cancel) {}
        } message: { Text(verbatim: $0.text) }
        .alert("Method", isPresented: $isNamingMethod) {
            TextField("PROPFIND", text: $typedMethod).textInputAutocapitalization(.characters).autocorrectionDisabled()
            Button("OK") { if !typedMethod.isEmpty { model.method = typedMethod } }
            Button("Cancel", role: .cancel) {}
        }
        .alert("Save request", isPresented: $isNaming) {
            TextField("Name", text: $typedName)
            Button("Save") { if !model.saveNew(name: typedName, hasToolkit: purchase.hasToolkit) { export.sheet = .toolkit } }
            Button("Cancel", role: .cancel) {}
        }
        .exports(kind: "response", state: $export)
        .noticeToast($notice)
        .onLinkArrival { dismiss() }
        // Also covers a capture that starts or stops while this screen is open.
        .task(id: "\(captureManager.isCapturing) \(captureManager.isTunnelDisconnected) \(scenePhase == .active)") { await model.refreshCapture() }
        .onChange(of: scenePhase) { _, phase in if phase != .active { model.keepDraft() } }
        .onDisappear {
            model.cancel()
            model.keepDraft()
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() } }
        ToolbarItem(placement: .topBarTrailing) {
            Menu {
                if model.savedOriginal != nil {
                    Button("Save changes", systemImage: "square.and.arrow.down") { model.saveChanges() }.disabled(!model.hasUnsavedChanges)
                }
                Button(model.savedOriginal == nil ? "Save" : "Save as new", systemImage: "plus.square.on.square") {
                    guard model.canSaveMore(hasToolkit: purchase.hasToolkit) else { return export.sheet = .toolkit }
                    typedName = model.suggestedName
                    isNaming = true
                }
                .disabled(model.isBlank)
                Button(purchase.hasToolkit ? "Copy as cURL" : PlanName.locked("Copy as cURL", by: PlanName.toolkit), systemImage: "doc.on.doc", action: copyCurl)
                    .disabled(model.isBlank)
                Button("Clear request", systemImage: "trash", role: .destructive) { model.clear() }.disabled(model.isBlank)
            } label: { Image(systemName: "ellipsis.circle").tapTarget() }
            .accessibilityLabel("Actions")
        }
        ToolbarItem(placement: .confirmationAction) {
            if model.phase == .idle {
                Button("Send") {
                    UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
                    model.send()
                }
                .accessibilityLabel(model.isCaptureRunning ? "Stop capture and send" : "Send")
            } else {
                Button("Stop") { model.cancel() }
            }
        }
    }

    private func copyCurl() {
        guard purchase.hasToolkit else { return export.sheet = .toolkit }
        notice = model.curlCommand.map(ExchangeActions.copyCommand) ?? ExchangeActions.noCommandText
    }

    private func announceResult() {
        guard let outcome = model.result?.outcome else { return }
        let text = outcome.error.map(ResponseSections.text(for:)) ?? outcome.response.map { "Response \($0.status)" }
        if let text { AccessibilityNotification.Announcement(text).post() }
    }

    // MARK: Request

    private var requestSection: some View {
        BoxSection {
            AdaptiveRow(spacing: 12) {
                Menu {
                    ForEach(Self.methods, id: \.self) { method in Button(method) { model.method = method } }
                    Button("Other…") {
                        typedMethod = ""
                        isNamingMethod = true
                    }
                } label: {
                    HStack(spacing: 4) {
                        RequestMethodLabel(method: model.method)
                        Image(systemName: "chevron.up.chevron.down").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
                    }
                    .tapTarget()
                }
                .accessibilityLabel("Method")
                .accessibilityValue(model.method)
                LiteralTextField(label: "URL", text: $model.url, prompt: "https://", takesCommands: true, keyboard: .URL)
            }
            .id("request")
            if model.isCurlCommand {
                Button(purchase.hasToolkit ? "Fill from cURL" : PlanName.locked("Fill from cURL", by: PlanName.toolkit), systemImage: "text.badge.checkmark") {
                    guard purchase.hasToolkit else { return export.sheet = .toolkit }
                    if model.hasHeadersOrBody { isReplacing = true } else { model.fillFromCurl() }
                }
                .boxAction()
                .frame(minHeight: 28)
                .alert("Replace this request?", isPresented: $isReplacing) {
                    Button("Replace", role: .destructive) { model.fillFromCurl() }
                    Button("Cancel", role: .cancel) {}
                } message: { Text("The headers and the body are replaced by those of the command.") }
            }
            if let problem = model.problem, problem.headerID == nil { ProblemText(text: problem.text) }
            if let note = model.note { Label(note, systemImage: "info.circle").font(.body).foregroundStyle(.secondary) }
        } footer: {
            if model.isCaptureRunning { Text("A capture is running. It stops before the request is sent, so the request does not go through it.") }
        }
    }

    /// Finds the row by id, because a text field can still report a change after its row is deleted.
    private func field<Row: Identifiable, Value>(_ rows: ReferenceWritableKeyPath<RequestEditorModel, [Row]>, _ row: Row,
                                                 _ part: WritableKeyPath<Row, Value>) -> Binding<Value> {
        Binding {
            (model[keyPath: rows].first { $0.id == row.id } ?? row)[keyPath: part]
        } set: { value in
            guard let index = model[keyPath: rows].firstIndex(where: { $0.id == row.id }) else { return }
            model[keyPath: rows][index][keyPath: part] = value
        }
    }

    private var querySection: some View {
        BoxSection("Query") {
            ForEach(model.queryRows) { row in
                FieldRow(kind: "Parameter", name: field(\.queryRows, row, \.name), value: field(\.queryRows, row, \.value),
                         enabled: field(\.queryRows, row, \.enabled)) {
                    model.queryRows.removeAll { $0.id == row.id }
                }
            }
            AddRowButton(title: "Add parameter") { model.queryRows.append(QueryRow(name: "", value: "")) }
        }
    }

    private var headerSection: some View {
        let tags = HeaderPolicy.tags(for: model.headers)
        return BoxSection("Headers") {
            ForEach(model.headers) { header in
                FieldRow(kind: "Header", name: field(\.headers, header, \.name), value: field(\.headers, header, \.value),
                         enabled: field(\.headers, header, \.enabled), note: Self.note(tags[header.id]),
                         problem: model.problem?.headerID == header.id ? model.problem?.text : nil) {
                    model.headers.removeAll { $0.id == header.id }
                }
                .id(header.id)
            }
            AddRowButton(title: "Add header") { model.headers.append(HeaderField(name: "", value: "")) }
        }
    }

    private static func note(_ tag: HeaderPolicy.Tag?) -> String? {
        switch tag {
        case .setByIOS: return "Set by iOS, so this value is not sent."
        case .mayBeReplaced: return "iOS may replace this value."
        case .duplicate: return "Same name twice: iOS sends them as one header."
        case nil: return nil
        }
    }

    // MARK: Body

    private enum BodyType: String, CaseIterable {
        case json = "application/json", form = "application/x-www-form-urlencoded", text = "text/plain; charset=utf-8"

        var label: String {
            switch self {
            case .json: return "JSON"
            case .form: return "Form"
            case .text: return "Text"
            }
        }
    }

    /// Hidden for GET and HEAD, unless there is a body the user has to remove first.
    @ViewBuilder private var bodySection: some View {
        let isRefused = BodyRule.refusesBody(method: model.method)
        if !isRefused || !model.body.isEmpty {
            BoxSection {
                Picker("Type", selection: $model.contentType) {
                    Text("Not set").tag(String?.none)
                    ForEach(BodyType.allCases, id: \.self) { Text($0.label).tag(String?.some($0.rawValue)) }
                    if let typed = model.contentType, BodyType(rawValue: typed) == nil { Text(verbatim: typed).tag(String?.some(typed)) }
                }
                LiteralTextField(label: "Body", text: $model.body, prompt: "Empty", allowsNewLines: true, keyboard: .default)
                    .padding(.vertical, 4)
            } header: {
                Text("Body")
            } footer: {
                if isRefused {
                    Text(verbatim: "iOS does not send a body with \(model.method). Change the method or clear the body.")
                } else if !model.body.isEmpty, model.contentType == nil {
                    Text("Without a type, iOS sends this as a form.")
                }
            }
        }
    }

    // MARK: Reply

    @ViewBuilder private var reply: some View {
        if model.phase != .idle {
            BoxSection {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(model.phase == .stoppingCapture ? "Stopping the capture…" : "Waiting for the reply…").foregroundStyle(.secondary)
                }
                .accessibilityElement(children: .combine)
            } header: {
                Text("Response").id(Self.responseID)
            }
        } else if let result = model.result {
            ResponseSections(id: Self.responseID, model: model, result: result, export: $export)
        }
    }
}

/// Why the request was not sent.
private struct ProblemText: View {
    let text: String

    var body: some View {
        Label { Text(verbatim: text) } icon: { Image(systemName: "exclamationmark.circle.fill") }
            .font(.body).foregroundStyle(AppColors.criticalText)
            .fixedSize(horizontal: false, vertical: true)
    }
}

private struct AddRowButton: View {
    let title: String
    let action: () -> Void

    var body: some View {
        Button(action: action) { Label(title, systemImage: "plus.circle.fill").frame(minHeight: 28) }.boxAction()
    }
}

/// A name with its value under it. Swipe right turns the row off, swipe left deletes it.
private struct FieldRow: View {
    let kind: String
    @Binding var name: String
    @Binding var value: String
    @Binding var enabled: Bool
    var note: String?
    var problem: String?
    let delete: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            LiteralTextField(label: "\(kind) name", text: $name, prompt: "Name", color: .secondaryLabel).opacity(enabled ? 1 : 0.45)
            LiteralTextField(label: name.isEmpty ? "\(kind) value" : "Value of \(name)", text: $value, prompt: "Value").opacity(enabled ? 1 : 0.45)
            if !enabled { Text("Off, not sent").font(.body).foregroundStyle(.secondary) }
            if enabled, let note { Text(note).font(.body).foregroundStyle(.secondary) }
            if let problem { ProblemText(text: problem) }
        }
        .padding(.vertical, 2)
        .swipeActions(edge: .trailing) { Button("Delete", systemImage: "trash", role: .destructive, action: delete) }
        .swipeActions(edge: .leading) {
            Button(enabled ? "Turn off" : "Turn on", systemImage: enabled ? "eye.slash" : "eye") { enabled.toggle() }.tint(AppColors.info)
        }
    }
}
