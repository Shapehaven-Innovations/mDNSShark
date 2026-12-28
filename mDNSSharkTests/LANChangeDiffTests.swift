import Testing
import Foundation
@testable import mDNSShark

@Suite("Change history diff")
struct LANChangeDiffTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private let home = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:01")
    private let bare = LANNetwork(subnet: "192.168.1.0/24")

    private func record(_ name: String, first: TimeInterval = -1000, kind: LANIdentifierKind = .host, own: Bool? = nil) -> LANRecord {
        LANRecord(firstSeen: t0.addingTimeInterval(first), lastSeen: t0,
                  identifiers: [LANIdentifier(kind: kind, value: name, network: home)],
                  lastObserved: LANLastObserved(name: name, ip: "192.168.1.30"), ownPhone: own)
    }

    private func probe(_ open: [Int], probed: [Int] = [22, 80, 443, 445], certificates: [Int: String] = [:], answered: Bool? = nil) -> LANProbeSnapshot {
        LANProbeSnapshot(open: open, probedPorts: probed, certificates: certificates, tcpAnswered: answered ?? !open.isEmpty)
    }

    /// One row of a scan: the record it is bound to, and how.
    private struct Row {
        var record: LANRecord
        var probed: LANProbeSnapshot?
        var settled = true
        var binding: LANBinding?
    }

    private func scan(at seconds: TimeInterval, _ rows: [Row], on network: LANNetwork? = nil, wifi: WiFiNetwork? = nil,
                      candidates: [UUID] = []) -> LANChangeDiff.Scan {
        var observations: [LANObservation] = [], bindings: [UUID: LANBinding] = [:]
        for row in rows {
            let o = LANObservation(settled: row.settled, answered: row.settled, seenAt: t0.addingTimeInterval(seconds),
                                   isOwnPhone: row.record.ownPhone == true, probed: row.probed)
            observations.append(o)
            bindings[o.rowID] = row.binding ?? .record(row.record.id)
        }
        return LANChangeDiff.Scan(startedAt: t0.addingTimeInterval(seconds), network: network ?? home, wifi: wifi, observations: observations,
                                  bindings: bindings, ambiguousCandidates: candidates.isEmpty ? [:] : [UUID(): candidates])
    }

    /// Runs the scans in order, as the inventory would, and returns the entries.
    private func run(_ scans: [LANChangeDiff.Scan], records: [LANRecord]) -> [LANScanEntry] {
        scans.reduce(into: []) { history, scan in history.append(LANChangeDiff.entry(for: scan, records: records, history: history)) }
    }

    private func kinds(_ scans: [LANChangeDiff.Scan], _ records: [LANRecord]) -> [LANChangeKind] { run(scans, records: records).last?.events.map(\.kind) ?? [] }

    // MARK: presence

    @Test func theFirstScanOfANetworkHasNoChanges() {
        let old = record("a"), new = record("b", first: 0)
        #expect(kinds([scan(at: 0, [Row(record: old), Row(record: new)])], [old, new]).isEmpty)
        // History from another network does not make this one known.
        let far = LANNetwork(subnet: "10.0.0.0/24")
        let late = record("c", first: 60)
        #expect(kinds([scan(at: 0, [Row(record: old)], on: far), scan(at: 60, [Row(record: late)])], [old, late]).isEmpty)
    }

    @Test func aRecordCreatedByThisScanIsNew() {
        let a = record("a"), b = record("b", first: 60)
        let entries = run([scan(at: 0, [Row(record: a)]), scan(at: 60, [Row(record: a), Row(record: b)])], records: [a, b])
        #expect(entries[1].events.map(\.kind) == [.firstSeen])
        #expect(entries[1].events.first?.recordID == b.id)
        #expect(entries[1].events.first?.ip == "192.168.1.30")
    }

    @Test func addressEntriesAndThisPhoneNeverChange() {
        let a = record("a"), b = record("b"), address = record("192.168.1.9", first: 60, kind: .ip), phone = record("phone", first: 60, own: true)
        let all = [a, b, address, phone]
        #expect(kinds([scan(at: 0, [Row(record: a), Row(record: b)]), scan(at: 60, all.map { Row(record: $0) })], all).isEmpty)
        #expect(kinds([scan(at: 0, all.map { Row(record: $0) }), scan(at: 60, [Row(record: a), Row(record: b)])], all).isEmpty)
    }

    @Test func aMissingDeviceNeedsAnAnchoredNetwork() {
        let r = [record("a"), record("b"), record("c")]
        let all = r.map { Row(record: $0) }, two = Array(all.prefix(2))
        #expect(kinds([scan(at: 0, all), scan(at: 60, two)], r) == [.notSeen])
        #expect(kinds([scan(at: 0, all, on: bare), scan(at: 60, two, on: bare)], r).isEmpty)
        let other = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:02")
        #expect(kinds([scan(at: 0, all), scan(at: 60, two, on: other)], r).isEmpty)
        let wifi = WiFiNetwork(ssid: "Example")
        #expect(kinds([scan(at: 0, all, on: bare, wifi: wifi), scan(at: 60, two, on: bare, wifi: wifi)], r) == [.notSeen])
        #expect(kinds([scan(at: 0, all, on: bare, wifi: wifi), scan(at: 60, two, on: bare, wifi: WiFiNetwork(ssid: "Cafe"))], r).isEmpty)
    }

    @Test func aDeviceThatMayBeOnScreenIsNotMissing() {
        let r = [record("a"), record("b"), record("c")]
        let first = scan(at: 0, r.map { Row(record: $0) })
        let two = [Row(record: r[0]), Row(record: r[1])]
        #expect(kinds([first, scan(at: 60, two + [Row(record: r[2], binding: .held(r[2].id))])], r).isEmpty)
        #expect(kinds([first, scan(at: 60, two + [Row(record: r[2], settled: false)])], r).isEmpty)
        #expect(kinds([first, scan(at: 60, two, candidates: [r[2].id])], r).isEmpty)
    }

    @Test func aScanWithFewAnswersCallsNothingMissing() {
        let r = [record("a"), record("b"), record("c")]
        #expect(kinds([scan(at: 0, r.map { Row(record: $0) }), scan(at: 60, [Row(record: r[0])])], r).isEmpty)
    }

    @Test func returnedNeedsAnEarlierNotSeen() {
        let r = [record("a"), record("b"), record("c")]
        let all = r.map { Row(record: $0) }, two = Array(all.prefix(2))
        let entries = run([scan(at: 0, all), scan(at: 60, two), scan(at: 120, two), scan(at: 180, all), scan(at: 240, all)], records: r)
        #expect(entries.map { $0.events.map(\.kind) } == [[], [.notSeen], [], [.returned], []])
    }

    @Test func runningTheSameScanAgainGivesTheSameEvents() {
        let r = [record("a"), record("b"), record("c")]
        var history = run([scan(at: 0, r.map { Row(record: $0) })], records: r)
        let second = scan(at: 60, [Row(record: r[0]), Row(record: r[1])])
        let first = LANChangeDiff.entry(for: second, records: r, history: history)
        history.append(first)
        #expect(LANChangeDiff.entry(for: second, records: r, history: history).events == first.events)
        // The missing device answers late: the same scan no longer lists it.
        #expect(LANChangeDiff.entry(for: scan(at: 60, r.map { Row(record: $0) }), records: r, history: history).events.isEmpty)
    }

    // MARK: ports

    /// The port event of a second scan, given both probes of one device.
    private func ports(_ first: LANProbeSnapshot?, _ second: LANProbeSnapshot?) -> [[Int]]? {
        let a = record("a")
        let event = run([scan(at: 0, [Row(record: a, probed: first)], on: bare), scan(at: 60, [Row(record: a, probed: second)], on: bare)],
                        records: [a]).last?.events.first { $0.kind == .portsChanged }
        return event.map { [$0.opened ?? [], $0.closed ?? []] }
    }

    @Test func openedAndClosedPortsAreListed() {
        #expect(ports(probe([22, 80]), probe([80, 445])) == [[445], [22]])
        #expect(ports(probe([22]), probe([22])) == nil)
    }

    @Test func aRowThatWasNotProbedHasNoPortChange() {
        #expect(ports(probe([22]), nil) == nil)
        #expect(ports(nil, probe([22])) == nil)
    }

    @Test func aSleepingDeviceNeitherClosesNorOpensPorts() {
        #expect(ports(probe([22, 445]), probe([], answered: false)) == nil)
        #expect(ports(probe([], answered: false), probe([22, 445])) == nil)
        // The scan before it slept is still the one compared with.
        let a = record("a")
        let entries = run([scan(at: 0, [Row(record: a, probed: probe([22]))]), scan(at: 60, [Row(record: a, probed: probe([], answered: false))]),
                           scan(at: 120, [Row(record: a, probed: probe([22, 80]))])], records: [a])
        #expect(entries.map { $0.events.first?.opened } == [nil, nil, [80]])
    }

    @Test func aRefusedConnectionProvesPortsClosed() {
        #expect(ports(probe([22]), probe([], answered: true)) == [[], [22]])
    }

    @Test func onlyPortsTriedBothTimesAreCompared() {
        #expect(ports(probe([80], probed: [80]), probe([80, 8554], probed: [80, 8554])) == nil)
        #expect(ports(probe([80, 8554], probed: [80, 8554]), probe([80], probed: [80])) == nil)
    }

    // MARK: certificates

    @Test func aDifferentCertificateIsAChangeButAFirstOneIsNot() {
        let a = record("a")
        let entries = run([scan(at: 0, [Row(record: a, probed: probe([443]))]),
                           scan(at: 60, [Row(record: a, probed: probe([443], certificates: [443: "aa"]))]),
                           scan(at: 120, [Row(record: a, probed: probe([443]))]),
                           scan(at: 180, [Row(record: a, probed: probe([443], certificates: [443: "bb"]))])], records: [a])
        #expect(entries.map(\.events.count) == [0, 0, 0, 1])
        let event = entries[3].events.first
        #expect(event?.kind == .certificateChanged)
        #expect(event?.port == 443)
        #expect(event?.previousSHA256 == "aa")
        #expect(event?.currentSHA256 == "bb")
    }

    @Test func eventsUseTheSavedNameFirst() {
        var r = [record("cam.local"), record("b"), record("c")]
        r[0].userName = "Garage camera"
        let entries = run([scan(at: 0, r.map { Row(record: $0) }), scan(at: 60, [Row(record: r[1]), Row(record: r[2])])], records: r)
        #expect(entries[1].events.first?.name == "Garage camera")
        #expect(entries[1].events.first?.lastSeen == t0)
    }
}
