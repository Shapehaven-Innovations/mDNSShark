import HTTPExchange
import Testing
import Foundation
@testable import mDNSShark

@MainActor
@Suite("Search runs off the main thread and keeps up with a capture")
struct TrafficSearchTests {
    private func scope(_ text: String, exchanges: Bool = false) -> TrafficSearch.Scope {
        .init(text: text, chip: "All", decryptedOnly: exchanges, exchanges: exchanges)
    }

    private func packets(_ count: Int) -> [PacketModel] {
        (0..<count).map {
            PacketModel(frameNumber: $0 + 1, sourceIP: "10.0.0.2", destinationIP: "192.0.2.\($0)", sourcePort: 51_000, destinationPort: 443,
                        protocolName: "TCP", length: 40, info: $0.isMultiple(of: 2) ? "even" : "odd", hexDump: "")
        }
    }

    private func waitUntil(_ condition: () -> Bool) async -> Bool {
        for _ in 0..<300 {
            if condition() { return true }
            try? await Task.sleep(for: .milliseconds(10))
        }
        return false
    }

    @Test func findsPacketsOrExchangesAwayFromTheMainThread() async {
        let search = TrafficSearch(pause: .zero) { input in
            #expect(!Thread.isMainThread)
            return TrafficSearch.filter(input)
        }
        search.update(.init(scope: scope("even"), packets: packets(10), rows: []))
        #expect(await waitUntil { search.exact(for: scope("even"))?.packets.count == 5 })
        let rows = ["one.example", "two.example"].map { host in
            let record = ExchangeFixture.record(host)
            return ExchangeStore.Row(record: record, model: ExchangeRowModel(record: record), index: host, offset: 0, length: 0)
        }
        search.update(.init(scope: scope("two", exchanges: true), packets: packets(10), rows: rows))
        #expect(await waitUntil { search.exact(for: scope("two", exchanges: true))?.rows.map(\.record.host) == ["two.example"] })
    }

    @Test func entriesArrivingFasterThanASearchStillGiveResults() async {
        let search = TrafficSearch(pause: .zero) { input in
            Thread.sleep(forTimeInterval: 0.05)
            return TrafficSearch.filter(input)
        }
        var sawResultWhileBusy = false
        for count in 1...40 {
            search.update(.init(scope: scope("tcp"), packets: packets(count), rows: []))
            try? await Task.sleep(for: .milliseconds(10))
            if search.result != nil { sawResultWhileBusy = true }
        }
        #expect(sawResultWhileBusy)
        #expect(await waitUntil { search.result?.packets.count == 40 })
    }

    @Test func anOldTextIsShownButNeverExportedAndClearingWins() async {
        let search = TrafficSearch(pause: .milliseconds(20))
        search.update(.init(scope: scope("even"), packets: packets(4), rows: []))
        #expect(await waitUntil { search.result != nil })
        search.update(.init(scope: scope("odd"), packets: packets(4), rows: []))
        #expect(search.shown(for: scope("odd"))?.scope.text == "even")
        #expect(search.exact(for: scope("odd")) == nil)
        #expect(search.shown(for: scope("odd", exchanges: true)) == nil)
        search.update(nil)
        try? await Task.sleep(for: .milliseconds(200))
        #expect(search.result == nil)
    }

    @Test func aSearchAndTheUnsearchedListNeverStandInForEachOther() async {
        func hiding(_ text: String) -> TrafficSearch.Scope { .init(text: text, chip: "All", decryptedOnly: false, exchanges: false, hidesScan: true) }
        let search = TrafficSearch(pause: .zero)
        search.update(.init(scope: hiding("even"), packets: packets(4), rows: []))
        #expect(await waitUntil { search.result != nil })
        #expect(search.shown(for: hiding("odd")) != nil && search.shown(for: hiding(" ")) == nil)
        search.update(.init(scope: hiding(""), packets: packets(4), rows: []))
        #expect(await waitUntil { search.shown(for: hiding(""))?.packets.count == 4 })
        #expect(search.shown(for: hiding("even")) == nil)
    }

    @Test func waitingIsOnlyClaimedWhenSomethingCanArrive() {
        func title(capturing: Bool = true, access: Bool = true, inspection: Bool = true, certificate: Bool = true, recording: Bool = true) -> String {
            DecryptedEmptyState.make(isCapturing: capturing, hasAccess: access, inspectionOn: inspection, hasCertificate: certificate, recordingOn: recording).title
        }
        #expect(title() == "Waiting for HTTPS connections…")
        #expect(title(inspection: false, recording: false) == "TLS Inspection is off")
        #expect(title(certificate: false) == "No CA certificate")
        #expect(title(recording: false) == "Recording is off")
        #expect(title(access: false) == "No decrypted requests")
        #expect(title(capturing: false) == "No decrypted requests")
        #expect(title(capturing: false, inspection: false) == "TLS Inspection is off")
    }
}
