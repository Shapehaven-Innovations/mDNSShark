// mDNSShark/Settings/SettingsView.swift
import SwiftUI
import UniformTypeIdentifiers
import UIKit
import StoreKit

struct SettingsView: View {
    @EnvironmentObject var securityVM: SecurityViewModel
    @EnvironmentObject var bluetoothVM: BluetoothViewModel
    // The coordinator publishes only navigation and banner state, so reading scan and capture state through it adds no scan or packet re-renders.
    @EnvironmentObject private var coordinator: AppCoordinator
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var lanInventory: LANInventory
    @StateObject private var purchase = PurchaseManager.shared
    @State private var showManageSubscriptions = false
    @State private var restoreMessage: String?
    @State private var isRestoring = false

    // TLS toggle state
    @State private var tlsEnabled: Bool = SharedSettings.tlsInspectionEnabled
    @State private var installedCert: SecCertificate? = KeychainStore.loadCACert()
    @State private var showImportError: String? = nil
    @State private var showRemoveCertConfirm = false
    @State private var showRemoveProfileReminder = false
    @State private var pendingProfileReminder = false
    @State private var lastTLSError = ""

    // TLS sheet / warning state
    // A single item-driven sheet instead of four chained .sheet(isPresented:) modifiers
    // on the same view: that pattern flashes and auto-dismisses the first presentation
    // on iOS (SwiftUI only reliably tracks one presentation per view identity).
    @State private var activeSheet: TLSSheet?
    @State private var pendingCertExport: URL?
    @AppStorage("hasSeenTLSWarning") private var hasSeenTLSWarning = false

    // LAN devices
    @AppStorage(LANViewOrder.storageKey) private var lanViewOrder = LANViewOrder.default.rawValue
    @State private var showDeleteAllDevices = false
    @State private var deleteAllResult = LANInventory.DeleteAllResult.done

    @State private var recordExchanges = SharedSettings.exchangeRecordingEnabled
    @State private var recordResponseBodies = SharedSettings.exchangeResponseBodies

    // Bypass list
    @State private var bypassList: [String] = SharedSettings.tlsBypassList
    @State private var newBypassDomain = ""
    @State private var bypassProblem: String?

    // DNS
    @State private var dnsPrimary:   String = SharedSettings.dnsPrimary
    @State private var dnsSecondary: String = SharedSettings.dnsSecondary

    // Capture filters
    @State private var activeFilters: Set<String> = SharedSettings.captureFilterProtocols
    @State private var includeAllNetworks: Bool = SharedSettings.includeAllNetworksInCapture

    var body: some View {
        NavigationStack {
            ScrollViewReader { proxy in
                List {
                    upgradeSection
                    tlsSection
                    bypassListSection
                    dnsSection
                    captureFiltersSection
                    captureRoutingSection
                    lanDevicesSection
                    aboutSection
                    accountSection
                }
                .task {
                    guard let row = coordinator.navigation.settingsRow else { return }
                    // The rows exist only after the first layout.
                    try? await Task.sleep(for: .milliseconds(300))
                    withAnimation { proxy.scrollTo(row, anchor: .center) }
                    coordinator.navigation.settingsRowShown()
                }
            }
            .listStyle(.insetGrouped)
            .changedDeviceDestination()
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
            // Presentation modifiers (.sheet/.alert) must live on the List, not on a
            // Section inside it: List's row machinery (_VariadicView) enumerates a
            // Section's children and reapplies ambient modifiers to each one, so a
            // .sheet attached to a Section opens one PresentationHostingController per
            // row simultaneously. Only the first succeeds; the rest fail with "already
            // presenting" and SwiftUI's recovery resets the bound item back to nil,
            // which reads as the sheet flashing up then immediately back down.
            .sheet(item: $activeSheet, onDismiss: shareGeneratedCert) { sheet in
                switch sheet {
                case .importPicker: importPickerSheet
                case .pastePEM:     pastePEMSheet
                case .generateCA:   generateCASheet
                case .tlsWarning:   tlsWarningSheet
                case .paywall(let context): PaywallView(purchase: purchase, context: context)
                }
            }
            .manageSubscriptionsSheet(isPresented: $showManageSubscriptions)
            .onAppear {
                purchase.lastError = nil
                lastTLSError = SharedSettings.tlsInterceptorLastError
            }
            .alert("Import Error", isPresented: Binding(
                get: { showImportError != nil },
                set: { if !$0 { showImportError = nil } }
            ), actions: { Button("OK") { showImportError = nil } },
               message: { Text(showImportError ?? "") })
            .alert("Store Error", isPresented: Binding(
                // The paywall sheet shows its own Store Error alert; presenting this one
                // underneath it would fail and could clear the error before it is seen.
                get: { purchase.lastError != nil && !isPaywallOpen },
                set: { if !$0 { purchase.lastError = nil } }
            ), actions: { Button("OK") { purchase.lastError = nil } },
               message: { Text(purchase.lastError ?? "") })
            .alert("Restore finished", isPresented: Binding(
                get: { restoreMessage != nil },
                set: { if !$0 { restoreMessage = nil } }
            ), actions: { Button("OK") { restoreMessage = nil } },
               message: { Text(restoreMessage ?? "") })
            // Present the reminder only after the dialog has fully closed, or the alert can fail to show.
            .onChange(of: showRemoveCertConfirm) { _, isShowing in
                guard !isShowing, pendingProfileReminder else { return }
                pendingProfileReminder = false
                showRemoveProfileReminder = true
            }
            .confirmationDialog("Delete all saved LAN devices, including names and notes?", isPresented: $showDeleteAllDevices, titleVisibility: .visible) {
                Button("Delete All", role: .destructive) { deleteAllResult = coordinator.deleteAllSavedDevices() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This also removes the change history and anything saved by a newer version of the app.")
            }
            .alert(deleteAllResult == .historyKept ? "Change history could not be deleted" : "Saved devices could not be deleted",
                   isPresented: Binding(get: { deleteAllResult != .done }, set: { if !$0 { deleteAllResult = .done } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(deleteAllResult == .historyKept ? "The saved devices were deleted. Try again, or restart the app."
                                                     : "Nothing was deleted. Try again, or restart the app.")
            }
            .confirmationDialog("Remove the CA certificate?", isPresented: $showRemoveCertConfirm, titleVisibility: .visible) {
                Button("Remove Certificate", role: .destructive) { removeCertificate() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This deletes the CA and its private key from mDNSShark and turns off TLS Inspection.")
            }
            .alert("Remove the Profile in Settings", isPresented: $showRemoveProfileReminder,
                   actions: {
                       // iOS has no public deep link to VPN & Device Management; this opens the app's own Settings page.
                       Button("Open Settings") {
                           if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                       }
                       Button("Cancel", role: .cancel) {}
                   },
                   message: { Text("mDNSShark deleted its copy of the certificate. To finish, open Settings, go to General › VPN & Device Management, choose the mDNSShark profile, and remove it.") })
        }
    }

    private var isPaywallOpen: Bool {
        if case .paywall = activeSheet { return true }
        return false
    }

    // MARK: - Upgrade

    private var upgradeSection: some View {
        let tlsStatus = UpgradeRowModel.tlsStatus(hasAccess: purchase.hasAccess, ownsLifetime: purchase.ownsLifetime, state: purchase.subscriptionState)
        return Section("Upgrade") {
            ForEach(UpgradeRowModel.rows(proTools: purchase.proToolsCardState, tlsStatus: tlsStatus, tlsFrom: purchase.lowestBilledText)) { row in
                Button { activeSheet = .paywall(row.context) } label: { upgradeRow(row) }
                    .buttonStyle(.plain)
            }
        }
    }

    private func upgradeRow(_ row: UpgradeRowModel) -> some View {
        HStack(spacing: 12) {
            Image(systemName: row.symbol).foregroundStyle(AppColors.info).frame(minWidth: 28).accessibilityHidden(true)
            AdaptiveRow(spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(row.title)
                    Text(row.subtitle).font(.body).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if let trailing = row.trailing { Text(trailing).font(.body).foregroundStyle(.secondary) }
            }
            Image(systemName: "chevron.right")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Color(.tertiaryLabel))
                .accessibilityHidden(true)
        }
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    // MARK: - TLS Inspection

    private var tlsSection: some View {
        Section {
            if purchase.hasAccess {
                Toggle("Enable TLS Inspection", isOn: Binding(
                    get: { tlsEnabled },
                    set: { val in
                        if val && !hasSeenTLSWarning {
                            activeSheet = .tlsWarning
                        } else {
                            tlsEnabled = val
                            SharedSettings.tlsInspectionEnabled = val
                        }
                    }
                ))
                .tint(AppColors.info)
                .disabled(installedCert == nil && !tlsEnabled)

                if let cert = installedCert {
                    CertDetailCard(cert: cert)
                } else {
                    Text("Install a CA certificate to enable")
                        .font(.body)
                        .foregroundColor(.secondary)
                }

                Toggle("Record requests and responses", isOn: $recordExchanges)
                    .tint(AppColors.info)
                    .onChange(of: recordExchanges) { SharedSettings.exchangeRecordingEnabled = recordExchanges }
                Toggle("Response bodies (beta)", isOn: $recordResponseBodies)
                    .tint(AppColors.info)
                    .disabled(!recordExchanges)
                    .onChange(of: recordResponseBodies) { SharedSettings.exchangeResponseBodies = recordResponseBodies }
                    .id(SettingsRow.responseBodies)

                Button("Import from Files…") { activeSheet = .importPicker }
                Button("Paste PEM / P12…")   { activeSheet = .pastePEM }
                Button("Generate CA…")       { activeSheet = .generateCA }

                if installedCert != nil {
                    Button("Remove Certificate", role: .destructive) { showRemoveCertConfirm = true }
                }

                lastTLSErrorRow

                // Subscribers can still switch to yearly or buy lifetime.
                if !purchase.ownsLifetime {
                    seePlansRow
                }
                subscriptionStatusRows

                // "N connection(s) dropped" / "Last: ..." UI disabled
                // Drop counters are hidden because tlsInterceptorDropCount has no reset path.
                // #if DEBUG
                // TimelineView(.periodic(from: .now, by: 2)) { _ in
                //     let reason = SharedSettings.tlsInterceptorLastError
                //     Text("Drops: \(SharedSettings.tlsInterceptorDropCount) Last: \(reason.isEmpty ? "none" : reason)")
                //         .font(.caption2)
                //         .foregroundColor(.secondary)
                // }
                // #endif
            } else {
                tlsGateView
            }
        } header: {
            Text("TLS Inspection")
        } footer: {
            Text(purchase.hasAccess ? "Needs a trusted CA certificate. HTTPS is decrypted only while this is on. Recording changes apply from the next capture. With recording off, only request text is logged. Headers and sizes are always recorded; response bodies use more memory during a capture." : "Every TLS plan includes Pro Tools.")
                .font(.caption)
        }
    }

    /// Locked state: the plans row plus status. Restore is on the paywall sheet and under About.
    @ViewBuilder
    private var tlsGateView: some View {
        seePlansRow
        // Billing retry drops the entitlement, so the payment-issue hint and Manage
        // button must also be reachable from the gate.
        subscriptionStatusRows
    }

    /// One row that opens the three-plan paywall sheet (the price detail lives in the sheet).
    private var seePlansRow: some View {
        Button { activeSheet = .paywall(.tls) } label: {
            HStack {
                AdaptiveRow(spacing: 8) {
                    Text("See plans")
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if let billed = purchase.lowestBilledText {
                        Text("from \(billed)")
                            .font(.body)
                            .foregroundColor(.secondary)
                    }
                }
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundColor(Color(.tertiaryLabel))
            }
        }
        .tint(AppColors.info)
        // The launch-time fetch can fail (offline, sandbox); retry so the price is never missing.
        .task { await purchase.loadProducts(reportErrors: false) }
    }

    /// Status line and Manage Subscription, shown whenever StoreKit reports a subscription state.
    /// Lifetime owners see "Lifetime access" instead; Manage stays only while a subscription
    /// is still auto-renewing, so they can cancel it.
    @ViewBuilder
    private var subscriptionStatusRows: some View {
        if purchase.ownsLifetime {
            Text("Lifetime access.")
                .font(.body)
                .foregroundColor(.secondary)
            if case .active = purchase.subscriptionState {
                Button("Manage Subscription") { showManageSubscriptions = true }
                    .font(.body)
            }
        } else {
            if let status = accessStatusText {
                Text(status)
                    .font(.body)
                    .foregroundColor(purchase.subscriptionState == .billingRetry ? AppColors.warningText : .secondary)
            }
            if purchase.subscriptionState != .none {
                Button("Manage Subscription") { showManageSubscriptions = true }
                    .font(.body)
            }
        }
    }

    private var accessStatusText: String? {
        switch purchase.subscriptionState {
        case .active(let date):    return PaywallPricing.renewalStatus(renews: date, price: purchase.renewalPrice)
        case .cancelled(let date): return "Subscription ends \(date.formatted(date: .abbreviated, time: .omitted))."
        case .billingRetry:        return "Payment issue. Update your payment method in Manage Subscription to keep access."
        case .expired, .none:      return nil
        }
    }

    // The app keeps only its own copy of the CA, so remind the user the trusted iOS profile stays installed.
    private func removeCertificate() {
        KeychainStore.deleteCAItems()
        installedCert = nil
        tlsEnabled = false
        SharedSettings.tlsInspectionEnabled = false
        pendingProfileReminder = true
    }

    /// Raw extension drop reason, kept here for diagnostics while the banner shows a plain-language version.
    @ViewBuilder
    private var lastTLSErrorRow: some View {
        if !lastTLSError.isEmpty {
            DisclosureGroup("Last TLS drop reason") {
                Text(lastTLSError)
                    .font(.body.monospaced())
                    .foregroundColor(.secondary)
                    .textSelection(.enabled)
            }
            .font(.body)
        }
    }

    /// The only place for the legal links; the paywalls keep just their own Restore.
    private var accountSection: some View {
        Section {
            Button {
                isRestoring = true
                Task {
                    if await purchase.restore() {
                        restoreMessage = PaywallPricing.restoreMessage(hasTLS: purchase.hasAccess, ownsProTools: purchase.proToolsOwned)
                    }
                    isRestoring = false
                }
            } label: {
                HStack {
                    Text("Restore Purchases").foregroundStyle(Color.primary)
                    Spacer()
                    if isRestoring { ProgressView().controlSize(.small) }
                }
            }
            .disabled(isRestoring)
            Link(destination: Self.termsURL) { Text("Terms of Use").foregroundStyle(Color.primary) }
            Link(destination: Self.privacyURL) { Text("Privacy Policy").foregroundStyle(Color.primary) }
        } footer: {
            Text("Restore re-checks your Apple Account for Pro Tools and TLS Inspection.")
        }
    }

    static let termsURL = URL(string: "https://www.apple.com/legal/internet-services/itunes/dev/stdeula/")!
    static let privacyURL = URL(string: "https://shapehaveninnovations.com/privacy")!
    static let supportURL = URL(string: "https://shapehaveninnovations.com/support")!

    // MARK: - Sheets

    private var importPickerSheet: some View {
        DocumentPickerView(
            allowedTypes: [UTType.data, UTType.item]
        ) { url in
            do {
                let data = try Data(contentsOf: url)
                try handleImport(data: data, ext: url.pathExtension.lowercased())
            } catch { showImportError = error.localizedDescription }
            activeSheet = nil
        }
    }

    private var pastePEMSheet: some View {
        PastePEMSheet { text, password in
            do { try handlePastedPEM(text: text, password: password) }
            catch { showImportError = error.localizedDescription }
            activeSheet = nil
        }
    }

    private var generateCASheet: some View {
        GenerateCASheet { confirmed in
            activeSheet = nil
            guard confirmed else { return }
            do { try generateCA() }
            catch { showImportError = error.localizedDescription }
        }
    }

    private var tlsWarningSheet: some View {
        TLSWarningSheet {
            hasSeenTLSWarning = true
            tlsEnabled = true
            SharedSettings.tlsInspectionEnabled = true
            activeSheet = nil
        } onCancel: {
            activeSheet = nil
        }
    }

    /// Runs once the Generate CA sheet has closed, because a share sheet cannot open on one that is closing.
    private func shareGeneratedCert() {
        guard let url = pendingCertExport else { return }
        pendingCertExport = nil
        Task { await SharePresenter.share([url]) }
    }

    // MARK: - Import logic

    private func handleImport(data: Data, ext: String, password: String = "") throws {
        if ext == "p12" || ext == "pfx" {
            let opts: [String: Any] = [kSecImportExportPassphrase as String: password]
            var items: CFArray?
            let status = SecPKCS12Import(data as CFData, opts as CFDictionary, &items)
            guard status == errSecSuccess,
                  let arr = items as? [[String: Any]],
                  let first = arr.first else { throw CertError.invalidPEM }
            let id = first[kSecImportItemIdentity as String] as! SecIdentity
            var certRef: SecCertificate?
            var keyRef: SecKey?
            SecIdentityCopyCertificate(id, &certRef)
            SecIdentityCopyPrivateKey(id, &keyRef)
            if let c = certRef { try KeychainStore.saveCACert(c) }
            if let k = keyRef  { try KeychainStore.saveCAKey(k) }
            installedCert = certRef
            hasSeenTLSWarning = false
        } else {
            let certData: Data
            if let pem = String(data: data, encoding: .utf8), pem.contains("-----BEGIN") {
                certData = try decodePEMBlock(pem)
            } else {
                certData = data
            }
            guard let cert = SecCertificateCreateWithData(nil, certData as CFData) else {
                throw CertError.invalidPEM
            }
            try KeychainStore.saveCACert(cert)
            installedCert = cert
            hasSeenTLSWarning = false
        }
    }

    private func handlePastedPEM(text: String, password: String) throws {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            let certDER = try decodePEMBlock(text)
            guard let cert = SecCertificateCreateWithData(nil, certDER as CFData) else {
                throw CertError.invalidPEM
            }
            try KeychainStore.saveCACert(cert)
            installedCert = cert
            hasSeenTLSWarning = false
        }
        if text.contains("PRIVATE KEY") {
            let keyDER = try decodePEMBlock(text)
            let attrs: [String: Any] = [
                kSecAttrKeyType as String:  kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
            ]
            var cfErr: Unmanaged<CFError>?
            guard let key = SecKeyCreateWithData(keyDER as CFData, attrs as CFDictionary, &cfErr) else {
                throw cfErr!.takeRetainedValue() as Error
            }
            try KeychainStore.saveCAKey(key)
        }
    }

    private func decodePEMBlock(_ pem: String) throws -> Data {
        var inside = false
        var base64 = ""
        for line in pem.components(separatedBy: "\n") {
            if line.hasPrefix("-----BEGIN") { inside = true; continue }
            if line.hasPrefix("-----END")   { break }
            if inside { base64 += line.trimmingCharacters(in: .whitespaces) }
        }
        guard !base64.isEmpty,
              let data = Data(base64Encoded: base64, options: .ignoreUnknownCharacters)
        else { throw CertError.invalidPEM }
        return data
    }

    private func generateCA() throws {
        let keyAttrs: [String: Any] = [
            kSecAttrKeyType as String:       kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256
        ]
        var cfErr: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(keyAttrs as CFDictionary, &cfErr) else {
            throw cfErr!.takeRetainedValue() as Error
        }
        let certDER = try X509CertBuilder.buildSelfSignedCA(cn: "mDNSShark CA", privateKey: privateKey)
        guard let cert = SecCertificateCreateWithData(nil, certDER as CFData) else {
            throw CertError.invalidPEM
        }
        try KeychainStore.saveCACert(cert)
        try KeychainStore.saveCAKey(privateKey)
        installedCert = cert
        // A new CA must be trusted in iOS again, so show the warning sheet on next enable.
        hasSeenTLSWarning = false
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("mDNSShark-CA.cer")
        try certDER.write(to: url)
        pendingCertExport = url
    }

    // MARK: - TLS Bypass List

    private var bypassListSection: some View {
        Section {
            HStack {
                TextField("Add domain (e.g. bank.com)", text: $newBypassDomain)
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
                    .onSubmit { addBypassDomain() }
                    .onChange(of: newBypassDomain) { bypassProblem = nil }
                Button { addBypassDomain() } label: {
                    Image(systemName: "plus.circle.fill")
                        .foregroundColor(AppColors.info)
                        .tapTarget()
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Add domain")
                .disabled(newBypassDomain.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            if let bypassProblem { Text(bypassProblem).font(.body).foregroundStyle(AppColors.criticalText) }
            ForEach(bypassList, id: \.self) { domain in
                Text(domain).font(.body)
            }
            .onDelete { idxs in
                bypassList.remove(atOffsets: idxs)
                SharedSettings.tlsBypassList = bypassList
            }
        } header: {
            Text("TLS Bypass List")
        } footer: {
            Text("Domains excluded from inspection. Add certificate-pinned apps (banking, health) or they will fail.")
                .font(.caption)
        }
    }

    private func addBypassDomain() {
        guard let domain = SharedSettings.bypassHost(from: newBypassDomain) else {
            bypassProblem = "Not a full domain. Enter one such as bank.com."
            return
        }
        guard !BypassRule.covers(domain, in: bypassList) else {
            bypassProblem = "\(domain) is already covered by this list."
            return
        }
        bypassList.append(domain)
        SharedSettings.tlsBypassList = bypassList
        newBypassDomain = ""
    }

    // MARK: - DNS Server

    private var dnsSection: some View {
        Section {
            AdaptiveRow {
                Text("Primary").fixedSize()
                TextField("8.8.8.8", text: $dnsPrimary)
                    .keyboardType(.numbersAndPunctuation)
                    .multilineTextAlignment(.trailing)
                    .onChange(of: dnsPrimary) { _, newValue in SharedSettings.dnsPrimary = newValue }
            }
            dnsProblem(dnsPrimary)
            dnsChips(for: $dnsPrimary) { SharedSettings.dnsPrimary = $0 }
            AdaptiveRow {
                Text("Secondary").fixedSize()
                TextField("8.8.4.4", text: $dnsSecondary)
                    .keyboardType(.numbersAndPunctuation)
                    .multilineTextAlignment(.trailing)
                    .onChange(of: dnsSecondary) { _, newValue in SharedSettings.dnsSecondary = newValue }
            }
            dnsProblem(dnsSecondary)
            dnsChips(for: $dnsSecondary) { SharedSettings.dnsSecondary = $0 }
        } header: {
            Text("DNS Server")
        } footer: {
            Text("Defaults to Google. This provider sees your DNS lookups. Standard reverse lookups of private addresses are not sent to a public server. Applies on next capture.")
                .font(.caption)
        }
    }

    @ViewBuilder private func dnsProblem(_ text: String) -> some View {
        if !text.isEmpty, !SharedSettings.isUsableDNSServer(text) {
            Text("Not a valid IPv4 address, so it is not used.").font(.body).foregroundStyle(AppColors.criticalText)
        }
    }

    /// Provider chips for one DNS field, so primary and secondary can each be any provider.
    private func dnsChips(for field: Binding<String>, save: @escaping (String) -> Void) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(dnsSuggestions, id: \.label) { s in
                    Button { field.wrappedValue = s.value; save(s.value) } label: {
                        Text(s.label)
                            .font(.footnote)
                            .padding(.horizontal, 12).padding(.vertical, 6)
                            .background(Color(.tertiarySystemFill))
                            .clipShape(Capsule())
                            .tapTarget()
                    }
                    .buttonStyle(.borderless)
                }
            }
        }
    }

    private let dnsSuggestions: [(label: String, value: String)] = [
        ("1.1.1.1 Cloudflare", "1.1.1.1"),
        ("9.9.9.9 Quad9",      "9.9.9.9"),
        ("8.8.8.8 Google",     "8.8.8.8")
    ]

    // MARK: - Capture Filters

    private var captureFiltersSection: some View {
        Section("Capture") {
            FlowLayout(spacing: 4) {
                ForEach(SharedSettings.allProtocols.sorted(), id: \.self) { proto in
                    let on = activeFilters.contains(proto)
                    Button {
                        if on { activeFilters.remove(proto) } else { activeFilters.insert(proto) }
                        SharedSettings.captureFilterProtocols = activeFilters
                    } label: {
                        Text(proto)
                            .font(.subheadline)
                            .padding(.horizontal, 14).padding(.vertical, 7)
                            .background(on ? AppColors.Badge.info : Color(.tertiarySystemFill))
                            .foregroundColor(on ? .white : .primary)
                            .clipShape(Capsule())
                            .tapTarget()
                    }
                    .buttonStyle(.borderless)
                    .accessibilityAddTraits(on ? .isSelected : [])
                }
            }
            .padding(.vertical, 4)
            if !SharedSettings.mdnsListenerStatus.isEmpty {
                Text("Last mDNS listener status: \(SharedSettings.mdnsListenerStatus)")
                    .font(.body)
                    .foregroundColor(.secondary)
                    .textSelection(.enabled)
            }
        }
    }

    // Experimental, see SharedSettings.includeAllNetworksInCapture. Off by
    // default (matches today's behavior). Only takes effect on the next
    // Start Capture, since it's part of the tunnel's saved VPN config, not
    // something changeable while a capture is already running. When on,
    // AppCoordinator auto-starts a network scan once the tunnel connects,
    // so the user never has to know about the separate header Scan button.
    private var captureRoutingSection: some View {
        Section {
            Toggle("Include LAN traffic", isOn: Binding(
                get: { includeAllNetworks },
                set: { val in
                    includeAllNetworks = val
                    SharedSettings.includeAllNetworksInCapture = val
                }
            ))
        } footer: {
            Text("Beta. Captures IPv4 traffic between this device and others on your network, router included. Also scans your network when capture starts. Applies next capture.")
        }
    }

    // MARK: - LAN Devices

    private var lanDevicesSection: some View {
        Section {
            Picker("View order", selection: $lanViewOrder) {
                ForEach(LANViewOrder.allCases) { Text($0.label).tag($0.rawValue) }
            }
            NavigationLink("Change history") { ChangesView() }
            Button("Delete all saved devices", role: .destructive) { showDeleteAllDevices = true }
        } header: {
            Text("LAN Devices")
        } footer: {
            VStack(alignment: .leading, spacing: 8) {
                if let notice = lanInventory.historyNotice { Text(notice).foregroundStyle(AppColors.warningText) }
                Text("Saved names, icons and notes stay on this device and in your device backups. Change history (ports, certificates, when a device was not seen) is stored with them. Bluetooth saved devices are not affected.")
            }
        }
    }

    // MARK: - About

    private static let writeReviewURL = URL(string: "https://apps.apple.com/app/id6741874026?action=write-review")!

    private var aboutSection: some View {
        Section("About") {
            Link(destination: URL(string: "https://github.com/Shapehaven-Innovations/mDNSShark#setting-up-tls-inspection")!) {
                IconRowLabel("Setup guide", systemImage: "arrow.up.right.square")
            }
            Link(destination: Self.writeReviewURL) {
                IconRowLabel("Rate mDNSShark", systemImage: "star")
            }
            Link(destination: ReviewPrompt.feedbackURL) {
                IconRowLabel("Send feedback", systemImage: "bubble.left.and.text.bubble.right")
            }
            NavigationLink {
                CryptoPaymentView()
            } label: {
                IconRowLabel("Pay with crypto", systemImage: "giftcard")
            }
            NavigationLink {
                LegalAdvisoriesView(viewModel: securityVM)
            } label: {
                IconRowLabel("Legal and Advisories", systemImage: "info.circle")
            }
            NavigationLink {
                AcknowledgementsView()
            } label: {
                IconRowLabel("Acknowledgements", systemImage: "doc.text")
            }
            Link(destination: Self.supportURL) {
                IconRowLabel("Support", systemImage: "questionmark.circle")
            }
        }
    }
}

// MARK: - TLS sheet routing

private enum TLSSheet: Identifiable, Hashable {
    case importPicker, pastePEM, generateCA, tlsWarning, paywall(PaywallContext)
    var id: Self { self }
}

// MARK: - Companion sheets

private struct DocumentPickerView: UIViewControllerRepresentable {
    let allowedTypes: [UTType]
    let onPick: (URL) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: allowedTypes)
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ vc: UIDocumentPickerViewController, context: Context) {}
    func makeCoordinator() -> Coordinator { Coordinator(onPick: onPick) }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: (URL) -> Void
        init(onPick: @escaping (URL) -> Void) { self.onPick = onPick }
        func documentPicker(_ c: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            guard let url = urls.first else { return }
            _ = url.startAccessingSecurityScopedResource()
            onPick(url)
            url.stopAccessingSecurityScopedResource()
        }
    }
}

private struct PastePEMSheet: View {
    @State private var text = ""
    @State private var password = ""
    let onDone: (String, String) -> Void
    var body: some View {
        NavigationStack {
            Form {
                Section("PEM / P12 Data") {
                    TextEditor(text: $text)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 180)
                }
                Section("Password (P12 only)") {
                    SecureField("Leave blank for PEM", text: $password)
                }
            }
            .navigationTitle("Paste Certificate")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Import") { onDone(text, password) }.disabled(text.isEmpty)
                }
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { onDone("", "") }
                }
            }
        }
    }
}

private struct GenerateCASheet: View {
    let onDone: (Bool) -> Void
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    Image(systemName: "key.fill")
                        .font(.largeTitle)
                        .foregroundColor(AppColors.info)
                    Text("Generate CA Certificate").font(.headline)
                    Text("This creates a new Certificate Authority key pair and exports the public certificate for you to install as a trusted root.\n\nThe Setup guide under About in Settings shows how to install and trust it.")
                        .font(.body)
                        .multilineTextAlignment(.center)
                        .padding()
                    Button("Generate & Export") { onDone(true) }
                        .buttonStyle(.borderedProminent).controlSize(.large)
                    Button("Cancel", role: .cancel) { onDone(false) }.controlSize(.large)
                }
                .padding()
            }
            .navigationTitle("Generate CA")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

private struct TLSWarningSheet: View {
    let onEnable: () -> Void
    let onCancel: () -> Void

    private let points: [(icon: String, text: String)] = [
        ("checkmark.seal", "Your CA certificate must be installed and trusted."),
        ("building.columns", "Add certificate-pinned apps (banking, health) to the Bypass List or they will fail."),
        ("bolt.slash", "QUIC (HTTP/3) is blocked so sites fall back to inspectable HTTPS, which may feel slightly slower.")
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            VStack(alignment: .leading, spacing: 8) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.largeTitle)
                    .foregroundColor(AppColors.warning)
                Text("Before you enable")
                    .font(.title2.weight(.bold))
                Text("mDNSShark will act as a TLS proxy for all HTTPS traffic.")
                    .font(.body)
                    .foregroundColor(.secondary)
            }

            VStack(alignment: .leading, spacing: 16) {
                ForEach(points, id: \.text) { point in
                    HStack(alignment: .top, spacing: 12) {
                        Image(systemName: point.icon)
                            .font(.body)
                            .foregroundColor(AppColors.info)
                            .frame(width: 24)
                        Text(point.text)
                            .font(.body)
                    }
                }
            }

            Spacer()

            VStack(spacing: 8) {
                Button(action: onEnable) {
                    Text("Enable TLS Inspection")
                        .font(.body.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .tint(AppColors.warning)
                Button("Cancel", role: .cancel, action: onCancel)
                    .controlSize(.large)
            }
        }
        .padding(24)
    }
}
