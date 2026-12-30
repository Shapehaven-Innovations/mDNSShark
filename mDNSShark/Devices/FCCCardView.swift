// The FCC ID card on the device detail screen, with its add and info sheets.
import SwiftUI
import SafariServices

struct FCCCardView: View {
    let fccID: String?
    let isModule: Bool
    /// Why the device cannot be changed, nil when it can.
    var disabledReason: String?
    /// Saves an ID, or removes it when nil.
    let onSave: (String?, Bool) -> Result<Void, LANEditError>

    private enum ActiveSheet: Int, Identifiable {
        case edit, info
        var id: Int { rawValue }
    }

    @State private var sheet: ActiveSheet?
    @State private var filing: FilingLink?
    @State private var confirmingDelete = false
    @State private var errorMessage: String?

    var body: some View {
        CardView {
            VStack(alignment: .leading, spacing: 10) {
                header
                if let fccID { saved(fccID) } else { empty }
                if let disabledReason { caption(disabledReason) }
                if let errorMessage { Text(errorMessage).font(.body).foregroundStyle(AppColors.criticalText) }
            }
        }
        .contextMenu { if fccID != nil, disabledReason == nil { editButtons } }
        .onLinkArrival {
            sheet = nil
            filing = nil
        }
        .sheet(item: $sheet) { which in
            switch which {
            case .edit: FCCEntryView(current: fccID ?? "", currentIsModule: isModule, onSave: onSave)
            case .info: FCCInfoView()
            }
        }
        .fullScreenCover(item: $filing) { SafariView(url: $0.url).ignoresSafeArea() }
    }

    private var header: some View {
        HStack(spacing: 4) {
            Text("FCC ID").font(.body.weight(.semibold)).accessibilityAddTraits(.isHeader)
            Spacer()
            if fccID != nil, disabledReason == nil {
                Menu { editButtons } label: { headerIcon("ellipsis.circle") }
                    .accessibilityLabel("Edit or delete FCC ID")
                    .confirmationDialog("Remove this FCC ID?", isPresented: $confirmingDelete, titleVisibility: .visible) {
                        Button("Remove", role: .destructive) {
                            if case .failure(let error) = onSave(nil, false) { errorMessage = error.message }
                        }
                        Button("Cancel", role: .cancel) {}
                    }
            }
            Button { sheet = .info } label: { headerIcon("info.circle") }
                .accessibilityLabel("About FCC IDs")
        }
    }

    /// A 44 point tap target that does not make the header taller.
    private func headerIcon(_ name: String) -> some View {
        Image(systemName: name).font(.title3)
            .frame(width: 44, height: 44).contentShape(Rectangle())
            .padding(.vertical, -11)
    }

    @ViewBuilder private var editButtons: some View {
        Button("Edit", systemImage: "pencil") { errorMessage = nil; sheet = .edit }
        Button("Delete", systemImage: "trash", role: .destructive) { confirmingDelete = true }
    }

    @ViewBuilder private var empty: some View {
        caption("A code on wireless devices sold in the US. Use it to see the public test file for this hardware, often with photos of the inside.")
        Button { sheet = .edit } label: {
            Text("Add FCC ID").fontWeight(.semibold).frame(maxWidth: .infinity)
        }
        .buttonStyle(.bordered)
        .controlSize(.large)
        .disabled(disabledReason != nil)
    }

    @ViewBuilder private func saved(_ id: String) -> some View {
        Divider()
        DetailRow(label: isModule ? "Module ID" : "ID", value: id, selectable: true)
        DetailRow(label: "Registered to", value: FCCGranteeDatabase.shared.name(forFCCID: id) ?? "Not in our list (ends March 2021)")
        caption("The company that filed, which may differ from the brand. Our offline list stops at March 2021.")
        if isModule {
            caption("\"Contains FCC ID\" identifies the radio module inside, not the whole product.")
                .padding(.leading, 10)
                .overlay(alignment: .leading) { AppColors.warning.frame(width: 3) }
        }
        caption("Photos and manuals may be withheld. If the page is not found, check the ID against the label.")
        if let url = FCCID.filingURL(id) {
            Button { filing = FilingLink(url: url) } label: {
                Text("View filing").fontWeight(.semibold).frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .accessibilityHint("Opens fccid.io")
        }
    }

    private func caption(_ text: String) -> some View {
        Text(text).font(.body).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct FilingLink: Identifiable {
    let url: URL
    var id: URL { url }
}

private struct SafariView: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> SFSafariViewController { SFSafariViewController(url: url) }
    func updateUIViewController(_ controller: SFSafariViewController, context: Context) {}
}
