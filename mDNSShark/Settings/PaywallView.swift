// mDNSShark/Settings/PaywallView.swift
// The paywall sheet: Pro Tools for scanner users, the three TLS Inspection plans for capture users.
// Every price shown comes from StoreKit via PurchaseManager, never hard-coded.
import SwiftUI

struct PaywallView: View {
    @ObservedObject var purchase: PurchaseManager
    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// The user's explicit pick; nil until they tap a row, so the preselection can
    /// follow the current plan once StoreKit reports it.
    @State private var selected: PurchaseManager.Plan?
    @State private var inFlight = false
    @State private var loading = false
    /// True after a fetch has ended, so a missing product means "not for sale" and not "still loading".
    @State private var loadFinished = false
    @State private var context: PaywallContext
    @State private var restoreMessage: String?

    // Vertical rhythm, scaled with Dynamic Type so the gaps grow with the text.
    /// Header and feature list read as one group, so their gap stays close to the
    /// gap between plan rows.
    @ScaledMetric(relativeTo: .body) private var headerGap: CGFloat = 20
    @ScaledMetric(relativeTo: .body) private var featureIcon: CGFloat = 32
    /// Gap between the feature list and the plans; grows with spare height up to the max.
    @ScaledMetric(relativeTo: .body) private var sectionGap: CGFloat = 24
    @ScaledMetric(relativeTo: .body) private var sectionGapMax: CGFloat = 48
    /// Gap inside a section: between plan rows and between the footer's lines.
    @ScaledMetric(relativeTo: .body) private var itemGap: CGFloat = 12
    @ScaledMetric(relativeTo: .body) private var rowVerticalPadding: CGFloat = 12
    /// How far a badge overhangs its row's top edge; the row gets that much extra
    /// room above it so the badge never crowds the row before.
    @ScaledMetric(relativeTo: .caption2) private var badgeOverhang: CGFloat = 9

    init(purchase: PurchaseManager, context: PaywallContext = .tls) {
        self.purchase = purchase
        _context = State(initialValue: context)
    }

    private var card: ProToolsCardState { purchase.proToolsCardState }
    private var shown: PaywallContext { PaywallPricing.shownContext(context, card: card, loadFinished: loadFinished) }

    var body: some View {
        // Header, features and plans scroll; the offer line, button and fine print are
        // pinned in a bottom inset so they never fall below the fold (iPhone SE,
        // large text). At accessibility sizes the long fine print would make the
        // pinned footer taller than half the screen, so it scrolls with the content.
        GeometryReader { sheet in
            let finePrintScrolls = finePrintScrolls(sheetHeight: sheet.size.height)
            GeometryReader { scrollArea in
                ScrollView(showsIndicators: true) {
                    VStack(spacing: 0) {
                        header
                        features
                            .padding(.top, headerGap)
                        Spacer(minLength: sectionGap)
                            .frame(maxHeight: sectionGapMax)
                        if shown == .proTools {
                            proToolsRow
                        } else {
                            plans
                            if availablePlans.isEmpty {
                                loadingState
                                    .padding(.top, itemGap)
                            }
                        }
                        if finePrintScrolls {
                            finePrint
                                .padding(.top, sectionGap)
                            otherOffer
                        }
                    }
                    .padding(.horizontal, 20)
                    .padding(.top, 4)
                    .padding(.bottom, sectionGap)
                    // Fill the area above the footer so the flexible gap can spread
                    // short content; taller content simply scrolls.
                    .frame(minHeight: scrollArea.size.height
                           - scrollArea.safeAreaInsets.top - scrollArea.safeAreaInsets.bottom)
                }
            }
            .safeAreaInset(edge: .top, spacing: 0) { topBar }
            .safeAreaInset(edge: .bottom, spacing: 0) { footer(finePrintScrolls: finePrintScrolls) }
        }
        .background(Color(.systemGroupedBackground).ignoresSafeArea())
        .presentationDragIndicator(.visible)
        .onAppear { ReviewAskGuard.shared.notePaywallShown() }
        // The launch-time fetch can fail (offline, sandbox); retry so prices are never missing.
        .task { await reload(reportErrors: false) }
        .onDisappear { purchase.pendingMessage = nil }
        // Close once a purchase lands. A current subscriber already has access, so
        // watch the expiry (lifetime or a yearly switch changes it), not hasAccess alone.
        .onChange(of: purchase.expiry) { _, _ in
            if purchase.hasAccess { dismiss() }
        }
        .onChange(of: purchase.proToolsOwned) { _, owned in
            if owned, context == .proTools { dismiss() }
        }
        .alert("Sent for approval", isPresented: Binding(
            get: { purchase.pendingMessage != nil },
            set: { if !$0 { purchase.pendingMessage = nil } }
        ), actions: { Button("OK") { purchase.pendingMessage = nil } },
           message: { Text(purchase.pendingMessage ?? "") })
        .alert("Restore finished", isPresented: Binding(
            get: { restoreMessage != nil },
            set: { if !$0 { restoreMessage = nil } }
        ), actions: { Button("OK") { restoreMessage = nil } },
           message: { Text(restoreMessage ?? "") })
        .alert("Store Error", isPresented: Binding(
            get: { purchase.lastError != nil },
            set: { if !$0 { purchase.lastError = nil } }
        ), actions: { Button("OK") { purchase.lastError = nil } },
           message: { Text(purchase.lastError ?? "") })
    }

    // MARK: - Top bar

    /// Fixed above the content, so neither button covers text while it scrolls. Capped, because it never scrolls away.
    private var topBar: some View {
        HStack {
            Button { restore() } label: { Text("Restore").font(.subheadline).tapTarget() }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .disabled(inFlight)
            Spacer()
            Button { dismiss() } label: {
                Image(systemName: "xmark.circle.fill")
                    .font(.title2)
                    .symbolRenderingMode(.hierarchical)
                    .foregroundStyle(.secondary)
                    .tapTarget()
            }
            .accessibilityLabel("Close")
        }
        .dynamicTypeSize(...DynamicTypeSize.accessibility1)
        .padding(.leading, 20).padding(.trailing, 8).padding(.top, 12)
        .background(Color(.systemGroupedBackground))
    }

    // MARK: - Scrolling content

    private var header: some View {
        VStack(spacing: 6) {
            Text(shown == .proTools ? "Pro Tools" : "TLS Inspection")
                .font(.title.weight(.bold))
                .accessibilityAddTraits(.isHeader)
            Text(shown == .proTools ? "Take your scan results with you. Pay once." : "See what is inside your own HTTPS traffic.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            if context == .proTools, shown == .tls, !availablePlans.isEmpty {
                Text("Pro Tools can't be bought on its own right now. Every TLS plan includes it.")
                    .font(.subheadline.weight(.medium))
                    .padding(.top, 6)
            }
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
    }

    private var features: some View {
        VStack(alignment: .leading, spacing: 14) {
            if shown == .proTools {
                feature("doc.richtext", "Security report as PDF", "To send to a client, landlord or IT")
                feature("clock.arrow.circlepath", "Full change history", "Earlier scans, not only the latest one")
                feature("tablecells", "Device list as CSV or JSON", "For spreadsheets and other tools")
                feature("paperplane", "Unlimited saved requests", "And cURL commands, pasted or copied")
            } else {
                feature("lock.open.fill", "Decrypted requests and responses, paired", "From this iPhone, during a capture")
                feature("checkmark.seal.fill", "Includes Pro Tools", "PDF report, full history, CSV, JSON and cURL")
                feature("info.circle", "Needs a CA certificate you install and trust")
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func feature(_ symbol: String, _ title: String, _ detail: String? = nil) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: symbol)
                .font(.body)
                .foregroundStyle(AppColors.info)
                .frame(width: featureIcon, height: featureIcon)
                .background(AppColors.info.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.body)
                if let detail { Text(detail).font(.footnote).foregroundStyle(.secondary) }
            }
        }
        .accessibilityElement(children: .combine)
    }

    /// The one Pro Tools offer, or how the user already has it.
    @ViewBuilder private var proToolsRow: some View {
        switch card {
        case .buy(let price):
            rowContent(name: "Pro Tools", subtitle: "One-time purchase, no subscription", price: price, detail: "once", emphasized: true)
                .modifier(OfferRow(isSelected: true))
                .accessibilityElement(children: .combine)
        case .included, .purchased:
            rowContent(name: "Pro Tools", subtitle: card == .included ? "Included with your TLS plan" : "Purchased", price: nil, detail: nil, emphasized: false)
                .modifier(OwnedRow())
                .accessibilityElement(children: .combine)
        case .unavailable:
            ProgressView().frame(maxWidth: .infinity, minHeight: 60)
        }
    }

    private var plans: some View {
        VStack(spacing: itemGap) {
            // Only plans whose product loaded are offered, so one missing product
            // (e.g. lifetime not yet live) does not block the others. With none
            // loaded, all rows show as disabled placeholders above Retry.
            ForEach(availablePlans.isEmpty ? PurchaseManager.Plan.allCases : availablePlans, id: \.self) { plan in
                Group {
                    if plan == currentPlan {
                        currentPlanRow(plan)
                    } else {
                        planRow(plan)
                    }
                }
                .padding(.top, badge(for: plan) == nil ? 0 : badgeOverhang)
            }
        }
        .disabled(availablePlans.isEmpty || inFlight)
    }

    private func planRow(_ plan: PurchaseManager.Plan) -> some View {
        let isSelected = !purchasingDisabled && current == plan
        return Button { selected = plan } label: {
            planRowContent(plan, subtitle: subtitle(of: plan), emphasized: isSelected)
                .modifier(OfferRow(isSelected: isSelected))
                .overlay(alignment: .topLeading) {
                    if let badge = badge(for: plan) { badge }
                }
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        // A lifetime owner has nothing to pick: the other rows are shown for context only.
        .disabled(purchasingDisabled)
        .opacity(purchasingDisabled ? 0.45 : 1)
    }

    /// The plan the user is already on: not a button, clearly lower emphasis than the
    /// buyable rows in both appearances, marked so it still reads as one of the offers.
    private func currentPlanRow(_ plan: PurchaseManager.Plan) -> some View {
        planRowContent(plan, subtitle: currentPlanSubtitle(for: plan), emphasized: false)
            .modifier(OwnedRow())
            .overlay(alignment: .topLeading) {
                if let badge = badge(for: plan) { badge }
            }
            .accessibilityElement(children: .combine)
            .accessibilityValue("Current plan")
    }

    private func planRowContent(_ plan: PurchaseManager.Plan, subtitle: String?, emphasized: Bool) -> some View {
        rowContent(name: PaywallPricing.name(of: plan), subtitle: subtitle, price: price(of: plan), detail: priceDetail(of: plan),
                   // Stacked, only the yearly equivalent adds something to the subtitle.
                   stackedDetail: plan == .yearly, emphasized: emphasized)
    }

    /// Name, subtitle and price block side by side; stacked full-width at
    /// accessibility sizes so neither column wraps word by word.
    @ViewBuilder
    private func rowContent(name: String, subtitle: String?, price: String?, detail: String?, stackedDetail: Bool = false, emphasized: Bool) -> some View {
        let secondary: Color = emphasized ? Color.primary.opacity(0.7) : .secondary
        Group {
            if dynamicTypeSize.isAccessibilitySize {
                VStack(alignment: .leading, spacing: 4) {
                    Text(name).font(.headline)
                    // Guideline 3.1.2(c): the billed amount outranks any trial wording.
                    if let price {
                        Text(price).font(.title3.weight(.bold))
                    }
                    if let subtitle {
                        Text(subtitle).font(.caption).foregroundColor(secondary)
                    }
                    if stackedDetail, let detail {
                        Text(detail).font(.caption).foregroundColor(secondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(name).font(.headline)
                        if let subtitle {
                            Text(subtitle).font(.caption).foregroundColor(secondary)
                        }
                    }
                    Spacer(minLength: 8)
                    VStack(alignment: .trailing, spacing: 2) {
                        if let price {
                            Text(price).font(.title3.weight(.bold))
                        }
                        if let detail {
                            Text(detail)
                                .font(.caption)
                                .foregroundColor(secondary)
                                .lineLimit(1)
                                .fixedSize()
                        }
                    }
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, rowVerticalPadding)
        .frame(maxWidth: .infinity)
    }

    /// Best value on the default plan while it is for sale; the current plan marker
    /// otherwise. A lifetime owner sees no best-value badge at all.
    private func badge(for plan: PurchaseManager.Plan) -> AnyView? {
        if plan == currentPlan {
            return AnyView(badge("CURRENT PLAN", fill: Color(.label).opacity(0.7), text: Color(.systemBackground)))
        }
        if plan == PaywallPricing.defaultPlan, !purchasingDisabled {
            return AnyView(badge("BEST VALUE", fill: AppColors.Badge.info, text: .white))
        }
        return nil
    }

    private func badge(_ title: String, fill: Color, text: Color) -> some View {
        Text(title)
            .font(.caption2.weight(.heavy))
            .foregroundColor(text)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(Capsule().fill(fill))
            .offset(x: 12, y: -badgeOverhang)
    }

    @ViewBuilder
    private var loadingState: some View {
        if loading {
            ProgressView()
        } else {
            VStack(spacing: 6) {
                Text("Plans couldn't be loaded. Check your connection.")
                    .font(.footnote)
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
                Button("Retry") { Task { await reload(reportErrors: true) } }
                    .font(.footnote.weight(.semibold))
            }
        }
    }

    // MARK: - Pinned footer

    /// The offer line and button stay pinned at every size. The fine print
    /// scrolls with the content once pinning it would take about half the sheet:
    /// at accessibility sizes, and at large sizes on screens too short for it.
    private func finePrintScrolls(sheetHeight: CGFloat) -> Bool {
        dynamicTypeSize.isAccessibilitySize
            || (dynamicTypeSize >= .xLarge && sheetHeight < 700)
            || (dynamicTypeSize >= .xxLarge && sheetHeight < 900)
    }

    private func footer(finePrintScrolls: Bool) -> some View {
        VStack(spacing: itemGap) {
            if shown == .tls, let offer = offerLine {
                Text(offer)
                    .font(.headline)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            primaryButton
            if !finePrintScrolls {
                finePrint
                otherOffer
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, itemGap)
        .padding(.bottom, 8)
        .frame(maxWidth: .infinity)
        .background(Color(.systemGroupedBackground))
        .overlay(alignment: .top) { Divider() }
    }

    /// Billing disclosure (guideline 3.1.2).
    private var finePrint: some View {
        Text(shown == .proTools ? PaywallPricing.proToolsDisclosure(card) : disclosure)
            .font(.caption)
            .foregroundColor(.secondary)
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
    }

    /// The way to the other offer, for someone who opened the wrong one. Hidden once it has nothing to add.
    @ViewBuilder private var otherOffer: some View {
        if context == .proTools, shown == .proTools, !purchase.hasAccess, let from = purchase.lowestBilledText {
            otherOfferButton("Also available: TLS Inspection, from \(from)", opens: .tls)
        } else if context == .tls, case .buy(let price) = card {
            otherOfferButton("Only need exports and history? Pro Tools, \(price) once", opens: .proTools)
        }
    }

    private func otherOfferButton(_ title: String, opens other: PaywallContext) -> some View {
        Button { context = other } label: {
            Text(title).font(.footnote).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true).tapTarget()
        }
        .tint(AppColors.infoText)
        .disabled(inFlight)
    }

    private var primaryButton: some View {
        Button {
            let plan = current, buysProTools = shown == .proTools
            run { if buysProTools { await purchase.buyProTools() } else { await purchase.buy(plan) } }
        } label: {
            Text(shown == .proTools ? PaywallPricing.proToolsButtonTitle(card) : primaryButtonTitle)
                .font(.headline)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
        }
        .buttonStyle(.borderedProminent)
        .tint(AppColors.info)
        .disabled(!canBuy || inFlight)
    }

    private var canBuy: Bool {
        if shown == .proTools { return purchase.proToolsDisplayPrice != nil && !purchase.hasProTools }
        return !purchasingDisabled && purchase.product(for: current) != nil
    }

    // MARK: - Selection

    private var availablePlans: [PurchaseManager.Plan] {
        PurchaseManager.Plan.allCases.filter { purchase.product(for: $0) != nil }
    }

    private var currentPlan: PurchaseManager.Plan? { purchase.activePlan }

    private var purchasingDisabled: Bool { PaywallPricing.purchasingDisabled(currentPlan: currentPlan) }

    /// The plan the button acts on: never the current plan, see PaywallPricing.
    private var current: PurchaseManager.Plan {
        PaywallPricing.effectiveSelection(selected: selected, currentPlan: currentPlan, available: availablePlans)
    }

    // MARK: - Copy (all composed in PaywallPricing from store strings)

    /// Store trial wording, gated so nobody already on a plan ever sees it.
    private func trialText(for plan: PurchaseManager.Plan) -> String? {
        PaywallPricing.trialText(purchase.trialText(for: plan), currentPlan: currentPlan)
    }

    private func billed(for plan: PurchaseManager.Plan) -> String? {
        PaywallPricing.billedText(price: purchase.displayPrice(for: plan), period: purchase.periodText(for: plan))
    }

    private func subtitle(of plan: PurchaseManager.Plan) -> String? {
        PaywallPricing.rowSubtitle(for: plan, trialText: trialText(for: plan), billed: billed(for: plan),
                                   lifetimePrice: purchase.displayPrice(for: .lifetime))
    }

    private func currentPlanSubtitle(for plan: PurchaseManager.Plan) -> String? {
        plan == .lifetime ? nil : PaywallPricing.currentPlanSubtitle(state: purchase.subscriptionState)
    }

    /// The user's own price on their current plan, the store's on the others.
    private func price(of plan: PurchaseManager.Plan) -> String? {
        let displayPrice = purchase.displayPrice(for: plan)
        return plan == currentPlan ? PaywallPricing.currentPlanPrice(own: purchase.currentPlanPrice, displayPrice: displayPrice) : displayPrice
    }

    private func priceDetail(of plan: PurchaseManager.Plan) -> String? {
        switch plan {
        // Approximate: the yearly price is billed once, this is only its per-month equivalent.
        case .yearly:
            let own = plan == currentPlan ? purchase.currentPlanPrice : nil
            let perMonth = own.map { SubscriberPrice(amount: PaywallPricing.monthlyEquivalent(ofYearly: $0.amount), currencyCode: $0.currencyCode).text }
            return (perMonth ?? purchase.perMonthText(for: .yearly)).map { "≈ \($0) per month" }
        case .monthly:  return purchase.displayPrice(for: .monthly) == nil ? nil : "per month"
        case .lifetime: return purchase.displayPrice(for: .lifetime) == nil ? nil : "once"
        }
    }

    private var offerLine: String? {
        PaywallPricing.offerLine(for: current, currentPlan: currentPlan, trialText: trialText(for: current),
                                 billed: billed(for: current), lifetimePrice: purchase.displayPrice(for: .lifetime))
    }

    private var primaryButtonTitle: String {
        PaywallPricing.buttonTitle(for: current, currentPlan: currentPlan, trialText: trialText(for: current),
                                   lifetimePrice: purchase.displayPrice(for: .lifetime))
    }

    private var disclosure: String {
        PaywallPricing.disclosure(for: current, currentPlan: currentPlan, trialText: trialText(for: current),
                                  billed: billed(for: current), lifetimePrice: purchase.displayPrice(for: .lifetime))
    }

    // MARK: - Actions

    private func reload(reportErrors: Bool) async {
        guard !loading else { return }
        if !purchase.productsLoaded || (context == .proTools && card == .unavailable) {
            loading = true
            await purchase.loadProducts(reportErrors: reportErrors, waitingAtMost: .seconds(15))
            loading = false
        }
        loadFinished = true
    }

    /// Says what Restore found, unless it found what this sheet sells and the sheet is closing.
    private func restore() {
        let had = shown == .proTools ? purchase.hasProTools : purchase.hasAccess
        run {
            guard await purchase.restore() else { return }
            let has = shown == .proTools ? purchase.hasProTools : purchase.hasAccess
            if had || !has {
                restoreMessage = PaywallPricing.restoreMessage(hasTLS: purchase.hasAccess, ownsProTools: purchase.proToolsOwned)
            }
        }
    }

    private func run(_ operation: @escaping () async -> Void) {
        guard !inFlight else { return }
        inFlight = true
        Task {
            await operation()
            inFlight = false
        }
    }
}

/// The surface of an offer that can be bought.
private struct OfferRow: ViewModifier {
    let isSelected: Bool

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        content
            .background(isSelected ? AppColors.info.opacity(0.12) : Color(.secondarySystemGroupedBackground), in: shape)
            .overlay(shape.stroke(isSelected ? AppColors.info : .clear, lineWidth: 2))
    }
}

/// The surface of what the user already has: not a button, and clearly quieter than an offer in both appearances.
private struct OwnedRow: ViewModifier {
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        content
            .background(Color(.secondarySystemGroupedBackground).opacity(0.5), in: shape)
            .overlay(shape.strokeBorder(Color(.secondaryLabel).opacity(0.5), style: StrokeStyle(lineWidth: 1, dash: [5, 4])))
    }
}
