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

    private func probe(_ open: [Int], refused: [Int] = [], timedOut: [Int] = [], certificates: [Int: LANCertificate] = [:]) -> LANProbeSnapshot {
        LANProbeSnapshot(open: open, refused: refused, timedOut: timedOut, certificates: certificates)
    }

    /// One row of a scan: the record it is bound to, and how.
    private struct Row {
        var record: LANRecord
        var probed: LANProbeSnapshot?
        var settled = true
        var binding: LANBinding?
    }

    private func scan(at seconds: TimeInterval, _ rows: [Row], on network: LANNetwork? = nil, wifi: WiFiNetwork? = nil,
                      candidates: [UUID] = [], short: Bool = false) -> LANChangeDiff.Scan {
        var observations: [LANObservation] = [], bindings: [UUID: LANBinding] = [:]
        for row in rows {
            let o = LANObservation(settled: row.settled, answered: row.settled, seenAt: t0.addingTimeInterval(seconds),
                                   isOwnPhone: row.record.ownPhone == true, probed: row.probed)
            observations.append(o)
            bindings[o.rowID] = row.binding ?? .record(row.record.id)
        }
        return LANChangeDiff.Scan(startedAt: t0.addingTimeInterval(seconds), network: network ?? home, wifi: wifi, isShort: short, observations: observations,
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
        #expect(ports(probe([22, 80], refused: [445]), probe([80, 445], refused: [22])) == [[445], [22]])
        #expect(ports(probe([22], refused: [80]), probe([22], refused: [80])) == nil)
    }

    @Test func aRowThatWasNotProbedHasNoPortChange() {
        #expect(ports(probe([22]), nil) == nil)
        #expect(ports(nil, probe([22])) == nil)
    }

    @Test func aTimeoutNeitherClosesNorOpensAPort() {
        #expect(ports(probe([22]), probe([], refused: [80])) == nil)
        #expect(ports(probe([], refused: [80]), probe([22])) == nil)
        // The port keeps the state it had before the timeout, for the scan after it.
        let a = record("a")
        func last(_ first: LANProbeSnapshot, _ third: LANProbeSnapshot) -> [LANChangeEvent] {
            run([scan(at: 0, [Row(record: a, probed: first)]), scan(at: 60, [Row(record: a, probed: probe([80]))]),
                 scan(at: 120, [Row(record: a, probed: third)])], records: [a])[2].events
        }
        #expect(last(probe([22, 80]), probe([22, 80])).isEmpty)
        #expect(last(probe([22, 80]), probe([80], refused: [22])).first?.closed == [22])
        #expect(last(probe([80], refused: [22]), probe([22, 80])).first?.opened == [22])
    }

    /// The ports the last of these scans reports as opened; `short` lists the scans that were shortened.
    private func opened(_ probes: [LANProbeSnapshot], short: Set<Int> = []) -> [Int] {
        let a = record("a")
        let scans = probes.enumerated().map { scan(at: Double($0.offset) * 60, [Row(record: a, probed: $0.element)], short: short.contains($0.offset)) }
        return run(scans, records: [a]).last?.events.first { $0.kind == .portsChanged }?.opened ?? []
    }

    @Test func aPortBehindAFirewallOpensAfterTwoSilentScans() {
        let silent = probe([445], timedOut: [22])
        #expect(opened([silent, silent, probe([22, 445])]) == [22])
        #expect(opened([silent, silent, probe([22, 445]), probe([22, 445])]).isEmpty)
        #expect(opened([silent, probe([22, 445])]).isEmpty)
        // A short scan, a scan that did not try the port and one with no answer at all are not enough.
        #expect(opened([silent, silent, probe([22, 445])], short: [1]).isEmpty)
        #expect(opened([silent, probe([445]), probe([22, 445])]).isEmpty)
        #expect(opened([silent, probe([], timedOut: [22, 445]), probe([22, 445])]).isEmpty)
        #expect(opened([probe([], refused: [80], timedOut: [22]), silent, probe([22])]) == [22])
    }

    @Test func aSlowPortThatWasEverOpenSaysNothing() {
        let silent = probe([445], timedOut: [22]), open = probe([22, 445])
        #expect(opened([open, silent, silent, silent, open]).isEmpty)
        #expect(opened([open, silent, silent, open], short: [0]).isEmpty)
    }

    // MARK: short scans

    @Test func aShortScanSaysNothingAboutPresence() {
        let r = [record("a"), record("b"), record("c")]
        let all = r.map { Row(record: $0) }, two = Array(all.prefix(2))
        let entries = run([scan(at: 0, all), scan(at: 60, two, short: true), scan(at: 120, all), scan(at: 180, two, short: true), scan(at: 240, two)], records: r)
        #expect(entries.map { $0.events.map(\.kind) } == [[], [], [], [], [.notSeen]])
        // A network seen only by a short scan is still unknown to the first full one.
        #expect(kinds([scan(at: 0, two, short: true), scan(at: 60, all)], r).isEmpty)
    }

    @Test func aDeviceFirstFoundByAShortScanIsNewToTheNextFullOne() {
        let a = record("a"), b = record("b", first: 60)
        let entries = run([scan(at: 0, [Row(record: a)]), scan(at: 60, [Row(record: a), Row(record: b)], short: true),
                           scan(at: 120, [Row(record: a), Row(record: b)]), scan(at: 180, [Row(record: a), Row(record: b)])], records: [a, b])
        #expect(entries.map { $0.events.map(\.kind) } == [[], [], [.firstSeen], []])
    }

    // MARK: networks that cannot be recognised

    @Test func theSameAddressRangeWithOtherDevicesIsAFirstScan() {
        let mine = [record("a"), record("b"), record("c")], theirs = [record("x", first: 60), record("y", first: 60)]
        let extra = record("d", first: 60)
        let first = scan(at: 0, mine.map { Row(record: $0) }, on: bare)
        #expect(kinds([first, scan(at: 60, theirs.map { Row(record: $0) }, on: bare)], mine + theirs).isEmpty)
        #expect(kinds([first, scan(at: 60, ([mine[0], mine[1], extra]).map { Row(record: $0) }, on: bare)], mine + [extra]) == [.firstSeen])
    }

    @Test func aDifferentRouterOutweighsTheSameWiFiName() {
        let r = [record("a"), record("b"), record("c")]
        let wifi = WiFiNetwork(ssid: "Example"), other = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:02")
        #expect(kinds([scan(at: 0, r.map { Row(record: $0) }, wifi: wifi),
                       scan(at: 60, r.prefix(2).map { Row(record: $0) }, on: other, wifi: wifi)], r).isEmpty)
    }

    // MARK: certificates

    @Test func aDifferentCertificateIsAChangeButAFirstOneIsNot() {
        let a = record("a")
        let maker = LANCertificate(sha256: "aa", subject: "nas", issuer: "nas")
        func last(_ certificate: LANCertificate, after earlier: LANCertificate = maker) -> LANChangeEvent? {
            let entries = run([scan(at: 0, [Row(record: a, probed: probe([443]))]),
                               scan(at: 60, [Row(record: a, probed: probe([443], certificates: [443: earlier]))]),
                               scan(at: 120, [Row(record: a, probed: probe([443]))]),
                               scan(at: 180, [Row(record: a, probed: probe([443], certificates: [443: certificate]))])], records: [a])
            #expect(entries.prefix(3).flatMap(\.events).isEmpty)
            return entries[3].events.first
        }
        #expect(last(maker) == nil)
        let renewed = last(LANCertificate(sha256: "bb", subject: "nas", issuer: "nas"))
        #expect(renewed?.kind == .certificateChanged)
        #expect(renewed?.port == 443)
        #expect(renewed?.previousSHA256 == "aa")
        #expect(renewed?.currentSHA256 == "bb")
        #expect(renewed?.identityChanged == false)
        #expect(last(LANCertificate(sha256: "bb", subject: "other", issuer: "nas"))?.identityChanged == true)
        #expect(last(LANCertificate(sha256: "bb", subject: "nas", issuer: "CA"))?.identityChanged == true)
        #expect(last(LANCertificate(sha256: "bb", subject: "nas", issuer: "CA"), after: LANCertificate(sha256: "aa"))?.identityChanged == .some(nil))
    }

    @Test func eventsUseTheSavedNameFirst() {
        var r = [record("cam.local"), record("b"), record("c")]
        r[0].userName = "Garage camera"
        let entries = run([scan(at: 0, r.map { Row(record: $0) }), scan(at: 60, [Row(record: r[1]), Row(record: r[2])])], records: r)
        #expect(entries[1].events.first?.name == "Garage camera")
        #expect(entries[1].events.first?.lastSeen == t0)
    }

    @Test func anOpenPortThatWasInNoListBeforeIsNoChange() {
        #expect(ports(probe([22], refused: [80]), probe([22, 443], refused: [80])) == nil)
    }
}
