// mDNSShark/Packets/TrafficSearch.swift
import Foundation
import HTTPExchange

/// Runs the Packets search off the main thread, one filter at a time. Entries that arrive meanwhile queue one more run
/// instead of cancelling the current one, so a busy capture still gets results.
@MainActor
final class TrafficSearch: ObservableObject {
    /// What is searched; new entries do not change it.
    struct Scope: Equatable, Sendable {
        var text: String
        var chip: String
        var decryptedOnly: Bool
        var exchanges: Bool
        var hidesScan = false

        /// False when only the scan filter is on; such a list is never shown as a search result, or the other way round.
        var isSearching: Bool { !SearchQuery(text).terms.isEmpty }
    }

    struct Input: Sendable {
        var scope: Scope
        var packets: [PacketModel]
        var rows: [ExchangeStore.Row]
        var scanFilter: ScanTrafficFilter?
    }

    struct Result: Sendable {
        var scope: Scope
        var packets: [PacketModel] = []
        var rows: [ExchangeStore.Row] = []
        /// Packets left out before the search because this app's scan caused them.
        var hiddenScan = 0
    }

    @Published private(set) var result: Result?

    private let pause: Duration
    private let filter: @Sendable (Input) -> Result
    private var wanted: Scope?
    private var pending: Input?
    private var isRunning = false

    /// `pause` lets fast typing start one search.
    init(pause: Duration = .milliseconds(150), filter: @escaping @Sendable (Input) -> Result = { TrafficSearch.filter($0) }) {
        self.pause = pause
        self.filter = filter
    }

    /// An `input` of nil means that nothing is searched.
    func update(_ input: Input?) {
        wanted = input?.scope
        pending = input
        if input == nil { result = nil }
        guard input != nil, !isRunning else { return }
        isRunning = true
        Task { await run() }
    }

    /// The last result for the same list. While the text is still changing it may belong to the text before.
    func shown(for scope: Scope) -> Result? {
        guard var other = result?.scope, other.isSearching == scope.isSearching else { return nil }
        other.text = scope.text
        return other == scope ? result : nil
    }

    /// Only a result for exactly this text, for an export that must hold what was searched.
    func exact(for scope: Scope) -> Result? { result?.scope == scope ? result : nil }

    private func run() async {
        while pending != nil {
            try? await Task.sleep(for: pause)
            guard let input = pending else { break }
            pending = nil
            let filter = filter
            let found = await Task.detached(priority: .userInitiated) { filter(input) }.value
            if wanted == found.scope { result = found }
        }
        isRunning = false
    }

    nonisolated static func filter(_ input: Input) -> Result {
        let scope = input.scope
        if scope.exchanges { return Result(scope: scope, rows: PacketSearch.exchanges(input.rows, matching: scope.text)) }
        let listed = input.packets.listed(byChip: scope.chip, decryptedOnly: scope.decryptedOnly, hiding: input.scanFilter)
        return Result(scope: scope, packets: PacketSearch.packets(listed.packets, matching: scope.text), hiddenScan: listed.hiddenScan)
    }
}
