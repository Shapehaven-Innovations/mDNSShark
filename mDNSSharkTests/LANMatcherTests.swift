import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@Suite("LAN matcher")
struct LANMatcherTests {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    let net = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:01")
    let far = LANNetwork(subnet: "10.0.0.0/24", gatewayMAC: "3c:aa:00:00:00:02")
    let m1 = "3c:22:fb:00:00:01"
    let m2 = "3c:22:fb:00:00:02"
    let m3 = "3c:22:fb:00:00:03"
    let l1 = "02:11:22:33:44:01"
    let l2 = "02:11:22:33:44:02"

    func rec(id: UUID = UUID(), macs: [String] = [], hosts: [String] = [], ips: [String] = [],
             on n: LANNetwork? = nil, first: Date? = nil, last: Date? = nil, name: String? = nil) -> LANRecord {
        let n = n ?? net
        let ids = macs.map { LANIdentifier(kind: .mac, value: $0, network: n) }
            + hosts.map { LANIdentifier(kind: .host, value: $0, network: n) }
            + ips.map { LANIdentifier(kind: .ip, value: $0, network: n) }
        return LANRecord(id: id, userName: name, firstSeen: first ?? t0, lastSeen: last ?? t0, identifiers: ids)
    }

    func obs(ip: String? = "192.168.1.20", macs: [String] = [], hosts: [String] = [], at: Date? = nil,
             settled: Bool = true, answered: Bool = true, own: Bool = false, gateway: Bool = false) -> LANObservation {
        LANObservation(ip: ip, ipv4s: ip.map { [$0] } ?? [], macs: macs, hostNames: hosts, settled: settled,
                       answered: answered, seenAt: at ?? t0, isOwnPhone: own, isGateway: gateway)
    }

    func run(_ o: [LANObservation], _ r: [LANRecord], on n: LANNetwork? = nil) -> LANReconcileResult {
        LANMatcher.reconcile(o, records: r, network: n ?? net)
    }

    func values(_ r: LANRecord, _ kind: LANIdentifierKind) -> [String] {
        r.identifiers.filter { $0.kind == kind }.map(\.value)
    }

    // MARK: normalization

    @Test func macNormalizationAcceptsCommonSeparators() {
        for raw in ["3C-22-FB-00-00-01", "3c22.fb00.0001", "3c22fb000001", "3c:22:fb:0:0:1", " 3C:22:FB:00:00:01 "] {
            #expect(LANMatcher.normalizeMAC(raw) == "3c:22:fb:00:00:01", "\(raw)")
        }
    }

    @Test func macNormalizationRejectsUnusableAddresses() {
        for raw in ["00:00:00:00:00:00", "02:00:00:00:00:00", "02-00-00-00-00-00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:fb", "00:00:5e:00:01:05", "zz:zz", "3c:22", ""] {
            #expect(LANMatcher.normalizeMAC(raw) == nil, "\(raw)")
        }
    }

    @Test func locallyAdministeredIsDetected() {
        #expect(LANMatcher.isLocallyAdministered(l1))
        #expect(!LANMatcher.isLocallyAdministered(m1))
    }

    @Test func hostNormalization() {
        #expect(LANMatcher.normalizeHost("Lamp.LOCAL.") == "lamp.local")
        #expect(LANMatcher.normalizeHost("localhost") == nil)
        #expect(LANMatcher.normalizeHost("192.168.1.5") == nil)
        #expect(LANMatcher.normalizeHost("fe80::1") == nil)
        #expect(LANMatcher.normalizeHost("  ") == nil)
    }

    // MARK: the placeholder iOS returns for a hidden MAC

    @Test func aStoredPlaceholderGatewayNeverMatchesNetworks() {
        let hidden = "02:00:00:00:00:00"
        let a = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: hidden), b = LANNetwork(subnet: "10.0.0.0/24", gatewayMAC: hidden)
        #expect(!LANMatcher.compatible(a, b))
        #expect(!LANMatcher.anchored(a, nil, a, nil))
        #expect(a.knownGatewayMAC == nil && net.knownGatewayMAC == net.gatewayMAC)
        let entry = LANScanEntry(startedAt: t0, updatedAt: t0, network: a, bound: [], seen: [], snapshots: [:], events: [])
        #expect(!entry.hasAnchor)
        // Kept as stored until the real address is known.
        #expect(a.merged(with: LANNetwork(subnet: a.subnet)).gatewayMAC == hidden)
        #expect(a.merged(with: net).gatewayMAC == net.gatewayMAC)
    }

    @Test func aStoredPlaceholderIdentifierIsIgnoredButKept() {
        let hidden = "02:00:00:00:00:00"
        let old = rec(macs: [hidden], hosts: ["tv.local"])
        let r = run([obs(ip: "192.168.1.60", macs: [hidden], hosts: ["lamp.local"])], [old])
        #expect(r.records.count == 2)
        #expect(r.records.first { $0.id == old.id }.map { values($0, .mac) } == [hidden])
        #expect(r.records.first { $0.id != old.id }.map { values($0, .mac) } == [])
    }

    // MARK: network compatibility

    @Test func gatewayMACsDecideWhenBothKnown() {
        let a = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: m1)
        #expect(LANMatcher.compatible(a, LANNetwork(subnet: "10.0.0.0/24", gatewayMAC: m1)))
        #expect(!LANMatcher.compatible(a, LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: m2)))
    }

    @Test func missingGatewayMACFallsBackToSubnet() {
        let a = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: m1)
        #expect(LANMatcher.compatible(a, LANNetwork(subnet: "192.168.1.0/24")))
        #expect(!LANMatcher.compatible(a, LANNetwork(subnet: "10.0.0.0/24")))
    }

    @Test func udnSetIntersectionIsCompatible() {
        let a = LANNetwork(subnet: "10.0.0.0/24", gatewayUDNs: ["uuid:a", "uuid:b"])
        let b = LANNetwork(subnet: "172.16.0.0/24", gatewayUDNs: ["uuid:b", "uuid:c"])
        #expect(LANMatcher.compatible(a, b))
    }

    @Test func disjointUDNSetsAreIncompatible() {
        let a = LANNetwork(subnet: "192.168.1.0/24", gatewayUDNs: ["uuid:a"])
        let b = LANNetwork(subnet: "192.168.1.0/24", gatewayUDNs: ["uuid:z"])
        #expect(!LANMatcher.compatible(a, b))
    }

    @Test func emptyUDNSetFallsBackToSubnet() {
        let a = LANNetwork(subnet: "192.168.1.0/24", gatewayUDNs: ["uuid:a"])
        #expect(LANMatcher.compatible(a, LANNetwork(subnet: "192.168.1.0/24")))
    }

    @Test func lateAnchorIsKept() {
        let merged = LANNetwork(subnet: "192.168.1.0/24").merged(with: LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: m1, gatewayUDNs: ["uuid:a"]))
        #expect(merged.gatewayMAC == m1 && merged.gatewayUDNs == ["uuid:a"])
        #expect(merged.merged(with: LANNetwork(subnet: "192.168.1.0/24")) == merged)
    }

    // MARK: truth table

    @Test func globalMACMatchesAcrossNetworks() {
        let a = rec(macs: [m1], hosts: ["old.local"], ips: ["192.168.1.20"])
        let r = run([obs(ip: "10.0.0.7", macs: [m1], hosts: ["new.local"])], [a], on: far)
        #expect(r.records.count == 1)
        let out = r.records[0]
        #expect(out.id == a.id)
        #expect(out.identifiers.contains(LANIdentifier(kind: .host, value: "new.local", network: far)))
        #expect(out.identifiers.contains(LANIdentifier(kind: .mac, value: m1, network: far)))
        #expect(out.identifiers.contains(LANIdentifier(kind: .host, value: "old.local", network: net)))
    }

    @Test func sameHostDifferentGlobalMACsMakesSecondRecord() {
        let a = rec(macs: [m1], hosts: ["lamp.local"])
        let o = obs(macs: [m2], hosts: ["lamp.local"])
        let r = run([o], [a])
        #expect(r.records.count == 2)
        guard case .record(let id) = r.bindings[o.rowID] else { Issue.record("not bound"); return }
        #expect(id != a.id)
        #expect(r.suggestions.count == 1 && Set([r.suggestions[0].a, r.suggestions[0].b]) == [id, a.id])
    }

    @Test func rotatedLocalMACMatchesByHost() {
        let a = rec(macs: [l1], hosts: ["phone.local"])
        let r = run([obs(macs: [l2], hosts: ["phone.local"])], [a])
        #expect(r.records.count == 1)
        #expect(values(r.records[0], .mac) == [l1, l2])
    }

    @Test func localMACsKeepNewestFour() {
        let old = (1...4).map { "02:11:22:33:44:0\($0)" }
        let a = rec(macs: old, hosts: ["phone.local"])
        let r = run([obs(macs: ["02:11:22:33:44:09"], hosts: ["phone.local"])], [a])
        #expect(values(r.records[0], .mac) == ["02:11:22:33:44:02", "02:11:22:33:44:03", "02:11:22:33:44:04", "02:11:22:33:44:09"])
    }

    @Test func sameLocalMACDoesNotCrossNetworks() {
        let a = rec(macs: [l1], on: net)
        let r = run([obs(ip: "10.0.0.7", macs: [l1])], [a], on: far)
        #expect(r.records.count == 2)
    }

    @Test func sameLocalMACMatchesOnSameNetwork() {
        let a = rec(macs: [l1])
        #expect(run([obs(macs: [l1])], [a]).records.count == 1)
    }

    @Test func macAppearsOnHostRecord() {
        let a = rec(hosts: ["tv.local"], ips: ["192.168.1.20"])
        let r = run([obs(macs: [m1], hosts: ["tv.local"])], [a])
        #expect(r.records.count == 1)
        #expect(values(r.records[0], .mac) == [m1])
    }

    @Test func uneditedAddressEntryIsReplacedWhenMACAppears() {
        let entry = rec(ips: ["192.168.1.20"], first: t0 - 500)
        let r = run([obs(macs: [m1])], [entry])
        #expect(r.records.count == 1)
        #expect(r.records[0].id != entry.id)
        #expect(values(r.records[0], .mac) == [m1])
        #expect(r.records[0].firstSeen == t0 - 500)
    }

    @Test func editedAddressEntrySurvivesMACAppearing() {
        let entry = rec(ips: ["192.168.1.20"], name: "Printer")
        let o = obs(macs: [m1])
        let r = run([o], [entry])
        #expect(r.records.count == 2)
        #expect(r.records.contains { $0.id == entry.id && $0.userName == "Printer" })
        guard case .record(let id) = r.bindings[o.rowID] else { Issue.record("not bound"); return }
        #expect(id != entry.id)
        #expect(r.suggestions.count == 1)
    }

    @Test func ambiguousHostWritesNothing() {
        let a = rec(hosts: ["dup.local"])
        let b = rec(hosts: ["dup.local"])
        let o = obs(hosts: ["dup.local"])
        let r = run([o], [a, b])
        #expect(r.records == [a, b])
        #expect(r.bindings[o.rowID] == .ambiguous)
    }

    @Test func rowWithTwoHostKeysMatchesOneRecord() {
        let a = rec(hosts: ["a.local", "b.local"])
        #expect(run([obs(hosts: ["a.local", "b.local"])], [a]).records.count == 1)
    }

    @Test func hostKeysHittingDifferentRecordsAreAmbiguousWithoutMAC() {
        let a = rec(hosts: ["a.local"])
        let b = rec(hosts: ["b.local"])
        let o = obs(hosts: ["a.local", "b.local"])
        let r = run([o], [a, b])
        #expect(r.bindings[o.rowID] == .ambiguous)
        #expect(r.records == [a, b])
    }

    @Test func globalMACDecidesBetweenHostKeys() {
        let a = rec(macs: [m1], hosts: ["a.local"])
        let b = rec(macs: [l1], hosts: ["b.local"])
        let o = obs(macs: [m1], hosts: ["a.local", "b.local"])
        let r = run([o], [a, b])
        #expect(r.bindings[o.rowID] == .record(a.id))
        #expect(r.suggestions.count == 1)
    }

    @Test func macMatchMovesHostIdentifier() {
        let holder = rec(macs: [l1], hosts: ["tv.local"])
        let owner = rec(macs: [m1])
        let r = run([obs(macs: [m1], hosts: ["tv.local"])], [holder, owner])
        #expect(values(r.records.first { $0.id == owner.id }!, .host) == ["tv.local"])
        #expect(values(r.records.first { $0.id == holder.id }!, .host).isEmpty)
        #expect(r.suggestions.count == 1)
    }

    @Test func dualInterfaceHostDoesNotPingPong() {
        var records = [rec(macs: [m1], hosts: ["mac.local"]), rec(macs: [m2], hosts: ["mac.local"])]
        for macs in [[m1], [m2], [m1], [m2]] {
            records = run([obs(macs: macs, hosts: ["mac.local"])], records).records
        }
        #expect(values(records[0], .host) == ["mac.local"])
        #expect(values(records[1], .host) == ["mac.local"])
    }

    @Test func linkedCandidatesAreOneMatch() {
        let primary = UUID()
        var a = rec(id: primary, hosts: ["iphone.local"])
        var b = rec(hosts: ["iphone.local"])
        a.linkID = primary
        b.linkID = primary
        let o = obs(hosts: ["iphone.local"])
        #expect(run([o], [b, a]).bindings[o.rowID] == .record(primary))
    }

    @Test func linkedMemberStillMatchesItsOwnMAC() {
        let primary = UUID()
        var a = rec(id: primary, macs: [m1])
        var b = rec(macs: [m2])
        a.linkID = primary
        b.linkID = primary
        let o = obs(macs: [m2])
        #expect(run([o], [a, b]).bindings[o.rowID] == .record(b.id))
    }

    // MARK: address entries

    @Test func addressOnlyRescanDoesNotDuplicate() {
        let first = run([obs(ip: "192.168.1.40")], [])
        #expect(first.records.count == 1 && first.records[0].isAddressEntry)
        let second = run([obs(ip: "192.168.1.40", at: t0 + 60)], first.records)
        #expect(second.records.count == 1)
        #expect(second.records[0].id == first.records[0].id)
        #expect(second.records[0].lastSeen == t0 + 60)
    }

    @Test func addressOnlyNeverUpdatesIdentifiedRecord() {
        let a = rec(macs: [m1], ips: ["192.168.1.30"])
        let o = obs(ip: "192.168.1.30", at: t0 + 90)
        let r = run([o], [a])
        #expect(r.records == [a])
        #expect(r.bindings[o.rowID] == .held(a.id))
    }

    @Test func saveSeparateMovesTheAddressToANewEntry() {
        let a = rec(macs: [m1], ips: ["192.168.1.30"])
        let out = LANMatcher.saveSeparate(obs(ip: "192.168.1.30"), records: [a], network: net)
        #expect(out.count == 2)
        let old = out.first { $0.id == a.id }!
        let entry = out.first { $0.id != a.id }!
        #expect(values(old, .ip).isEmpty)
        #expect(entry.isAddressEntry && values(entry, .ip) == ["192.168.1.30"])
        #expect(old.keptSeparate == [entry.id] && entry.keptSeparate == [a.id])
        let again = run([obs(ip: "192.168.1.30")], out)
        #expect(again.records.count == 2)
        #expect(again.suggestions.isEmpty)
    }

    @Test func movedIdentifiedRecordFreesOldAddress() {
        let a = rec(macs: [m1], ips: ["192.168.1.30"])
        let moved = run([obs(ip: "192.168.1.31", macs: [m1])], [a])
        #expect(values(moved.records[0], .ip) == ["192.168.1.31"])
        let o = obs(ip: "192.168.1.30")
        let next = run([o], moved.records)
        #expect(next.records.count == 2)
        guard case .record(let id) = next.bindings[o.rowID] else { Issue.record("not bound"); return }
        #expect(id != a.id)
    }

    @Test func identifiedRowDropsLinkLocalAndUneditedEntriesAtItsAddresses() {
        let entry = rec(ips: ["192.168.1.31"])
        let a = rec(macs: [m1], ips: ["192.168.1.30"])
        let o = LANObservation(ip: "192.168.1.31", ipv4s: ["192.168.1.31", "169.254.9.9"], macs: [m1], seenAt: t0)
        let r = run([o], [a, entry])
        #expect(r.records.count == 1)
        #expect(values(r.records[0], .ip) == ["192.168.1.31"])
    }

    @Test func identifiedRowTakesAddressFromOtherIdentifiedRecord() {
        let stale = rec(macs: [m2], ips: ["192.168.1.31"])
        let a = rec(macs: [m1])
        let r = run([obs(ip: "192.168.1.31", macs: [m1])], [stale, a])
        #expect(values(r.records.first { $0.id == stale.id }!, .ip).isEmpty)
    }

    @Test func rowWithoutUsableIdentityIsTreatedAsAddressOnly() {
        let r = run([obs(ip: "192.168.1.50", macs: ["00:00:00:00:00:00"])], [])
        #expect(r.records.count == 1 && r.records[0].isAddressEntry)
    }

    // MARK: network and MAC hygiene

    @Test func missingGatewayMACKeepsOneNetwork() {
        let a = rec(hosts: ["tv.local"])
        let r = run([obs(hosts: ["tv.local"])], [a], on: LANNetwork(subnet: "192.168.1.0/24"))
        #expect(r.records.count == 1)
        #expect(r.records[0].identifiers.first { $0.kind == .host }?.network.gatewayMAC == "3c:aa:00:00:00:01")
    }

    @Test func lateGatewayMACIsAddedWhenMatchedByMAC() {
        let a = rec(macs: [m1], hosts: ["tv.local"], on: LANNetwork(subnet: "192.168.1.0/24"))
        let r = run([obs(macs: [m1], hosts: ["tv.local"])], [a])
        #expect(r.records[0].identifiers.first { $0.kind == .host }?.network.gatewayMAC == "3c:aa:00:00:00:01")
    }

    @Test func lateUDNIsAddedWhenRecordAlreadyHasAnAnchor() {
        let a = rec(hosts: ["tv.local"], on: LANNetwork(subnet: "192.168.1.0/24", gatewayUDNs: ["uuid:a"]))
        let current = LANNetwork(subnet: "192.168.1.0/24", gatewayUDNs: ["uuid:a", "uuid:b"])
        let r = run([obs(hosts: ["tv.local"])], [a], on: current)
        #expect(r.records[0].identifiers.first { $0.kind == .host }?.network.gatewayUDNs == ["uuid:a", "uuid:b"])
    }

    @Test func subnetOnlyRecordIsNotReAnchoredByAHostVisit() {
        let bare = LANNetwork(subnet: "192.168.1.0/24")
        let a = rec(hosts: ["tv.local"], on: bare)
        let r = run([obs(hosts: ["tv.local"])], [a])
        #expect(r.records[0].identifiers.first { $0.kind == .host }?.network == bare)
    }

    @Test func differentGatewaysSeparateSameSubnet() {
        let a = rec(hosts: ["tv.local"], on: LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:77"))
        #expect(run([obs(hosts: ["tv.local"])], [a]).records.count == 2)
    }

    @Test func sharedMACAcrossRowsIsIgnored() {
        let r = run([obs(ip: "192.168.1.21", macs: [m1], hosts: ["a.local"]),
                     obs(ip: "192.168.1.22", macs: [m1], hosts: ["b.local"])], [])
        #expect(r.records.count == 2)
        #expect(r.records.allSatisfy { values($0, .mac).isEmpty })
    }

    @Test func gatewayMACOnNonGatewayRowIsIgnored() {
        let gw = obs(ip: "192.168.1.1", macs: ["3c:aa:00:00:00:01"], hosts: ["router.local"], gateway: true)
        let bad = obs(ip: "192.168.1.60", macs: ["3c:aa:00:00:00:01"], hosts: ["box.local"])
        let r = run([gw, bad], [])
        let router = r.records.first { values($0, .host) == ["router.local"] }!
        let box = r.records.first { values($0, .host) == ["box.local"] }!
        #expect(values(router, .mac) == ["3c:aa:00:00:00:01"])
        #expect(values(box, .mac).isEmpty)
    }

    @Test func zeroMACIsIgnored() {
        let r = run([obs(macs: ["00:00:00:00:00:00"], hosts: ["x.local"])], [])
        #expect(values(r.records[0], .mac).isEmpty)
    }

    // MARK: writing rules

    @Test func unsettledOrSilentRowIsNotWritten() {
        let unsettled = obs(hosts: ["a.local"], settled: false)
        let silent = obs(ip: "192.168.1.9", hosts: ["b.local"], answered: false)
        let r = run([unsettled, silent], [])
        #expect(r.records.isEmpty)
        #expect(r.bindings[unsettled.rowID] == .unmatched)
    }

    @Test func unsettledRowStillBindsToAnExistingRecord() {
        let a = rec(hosts: ["a.local"])
        let o = obs(hosts: ["a.local"], at: t0 + 10, settled: false)
        let r = run([o], [a])
        #expect(r.records == [a])
        #expect(r.bindings[o.rowID] == .record(a.id))
    }

    @Test func newRecordTakesScanTimeAndObservedValues() {
        let o = LANObservation(name: "Lamp", ip: "192.168.1.20", ipv4s: ["192.168.1.20"], hostNames: ["lamp.local"],
                               manufacturer: "Acme", type: "smartHome", seenAt: t0)
        let r = run([o], [])
        #expect(r.records[0].firstSeen == t0 && r.records[0].lastSeen == t0)
        #expect(r.records[0].lastObserved == LANLastObserved(name: "Lamp", ip: "192.168.1.20", manufacturer: "Acme", type: "smartHome"))
    }

    @Test func aScanThatDidNotAskKeepsTheLastSeenValues() {
        func facts(_ label: String, _ value: String) -> [DeviceFact] { [DeviceFact(label: label, value: value, source: .portBanner, port: 22)].compactMap { $0 } }
        func o(_ sent: LANLastObserved, probed: Bool, at: Double) -> LANObservation {
            LANObservation(ip: "192.168.1.20", ipv4s: ["192.168.1.20"], hostNames: ["lamp.local"], seenAt: t0 + at,
                           probed: probed ? LANProbeSnapshot(open: [], refused: [], timedOut: [], certificates: [:]) : nil, sent: sent)
        }
        let all = LANLastObserved(system: "Linux", model: "L1", openPorts: [22], facts: facts("Title", "A"), loginFacts: facts("Host key", "K"), loginCheckedAt: t0, checkedAt: t0)
        let first = run([o(all, probed: true, at: 0)], []).records
        #expect(first.first?.lastObserved.facts == all.facts && first.first?.lastObserved.loginFacts == all.loginFacts)
        #expect(run([o(LANLastObserved(), probed: false, at: 10)], first).records.first?.lastObserved == first.first?.lastObserved)
        #expect(first.first?.lastObserved.checkedAt == t0)
        // Asked and nothing came: the old values go, what a login check gave stays.
        let empty = run([o(LANLastObserved(openPorts: [], facts: []), probed: true, at: 20)], first).records.first?.lastObserved
        #expect(empty?.facts?.isEmpty == true && empty?.system == nil && empty?.openPorts == [] && empty?.loginFacts == all.loginFacts && empty?.loginCheckedAt == t0)
        // A server that hangs up before its key only adds its reason.
        let refused = LANLastObserved(loginFacts: facts("Disconnect", "12"), loginCheckedAt: t0 + 30)
        let after = run([o(refused, probed: false, at: 30)], first).records.first?.lastObserved
        #expect(after?.loginFacts?.map(\.value) == ["K", "12"] && after?.loginCheckedAt == t0 + 30)
    }

    @Test func latePassKeepsScanTime() {
        let first = run([obs(hosts: ["a.local"], at: t0)], [])
        let late = run([obs(hosts: ["a.local"], at: t0)], first.records)
        #expect(late.records[0].lastSeen == t0)
        let stale = run([obs(hosts: ["a.local"], at: t0 - 100)], first.records)
        #expect(stale.records[0].lastSeen == t0 && stale.records[0].firstSeen == t0 - 100)
    }

    @Test func ownPhoneRowIsSaved() {
        #expect(run([obs(hosts: ["phone.local"], own: true)], []).records.count == 1)
    }

    @Test func noNetworkWritesNothing() {
        let o = obs(hosts: ["a.local"])
        let r = LANMatcher.reconcile([o], records: [], network: nil)
        #expect(r.records.isEmpty)
        #expect(r.bindings[o.rowID] == .unmatched)
    }

    @Test func userFieldsSurviveAScan() {
        var a = rec(hosts: ["a.local"], name: "Mine")
        a.notes = "shelf"
        a.known = true
        let r = run([LANObservation(name: "Other", ip: "192.168.1.20", hostNames: ["a.local"], seenAt: t0 + 5)], [a])
        #expect(r.records[0].userName == "Mine" && r.records[0].notes == "shelf" && r.records[0].known == true)
    }

    // MARK: prune

    @Test func pruneDropsOldestUneditedOnly() {
        let oldEdited = rec(hosts: ["e.local"], last: t0 - 9000, name: "Keep")
        let u1 = rec(hosts: ["1.local"], last: t0 - 300)
        let u2 = rec(hosts: ["2.local"], last: t0 - 200)
        let u3 = rec(hosts: ["3.local"], last: t0 - 100)
        let justSeen = rec(hosts: ["j.local"], last: t0 - 5000)
        let out = LANMatcher.prune([oldEdited, u1, u2, u3, justSeen], keeping: [justSeen.id], limit: 2)
        #expect(Set(out.map(\.id)) == [oldEdited.id, u3.id, justSeen.id])
    }

    @Test func reconcilePrunesPastTheLimit() {
        let old = (0..<5).map { rec(hosts: ["h\($0).local"], last: t0 - Double(1000 + $0)) }
        let r = LANMatcher.reconcile([obs(hosts: ["new.local"])], records: old, network: net, limit: 3)
        #expect(r.records.count == 3)
        #expect(r.records.contains { values($0, .host) == ["new.local"] })
    }

    @Test func iconOnlyRecordIsEdited() {
        var a = rec()
        #expect(!a.isEdited)
        a.icon = "tv"
        #expect(a.isEdited)
    }

    @Test func everyUserFieldMakesARecordEdited() {
        var blank = rec()
        blank.notes = "  "
        #expect(!blank.isEdited)
        let changes: [(inout LANRecord) -> Void] = [{ $0.userName = "x" }, { $0.notes = "n" }, { $0.typeOverride = "printer" },
                                                    { $0.known = false }, { $0.linkID = UUID() }]
        for change in changes {
            var r = rec()
            change(&r)
            #expect(r.isEdited)
        }
    }

    // MARK: router replacement

    func oldNet() -> LANNetwork { LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:99") }

    func swapRecords() -> [LANRecord] {
        let o = oldNet()
        return [rec(macs: [m1], hosts: ["a.local"], on: o), rec(macs: [m2], hosts: ["b.local"], on: o),
                rec(macs: [m3], hosts: ["c.local"], on: o), rec(hosts: ["off.local"], on: o),
                rec(ips: ["192.168.1.77"], on: o)]
    }

    let oldU = LANNetwork(subnet: "192.168.1.0/24", gatewayUDNs: ["uuid:old"])
    let newU = LANNetwork(subnet: "192.168.1.0/24", gatewayUDNs: ["uuid:new"])

    func hostRecordsOn(_ n: LANNetwork) -> [LANRecord] {
        ["a.local", "b.local", "c.local", "off.local"].map { rec(hosts: [$0], on: n) }
    }

    @Test func routerSwapWithThreeKnownHostsRetags() {
        let o = [obs(ip: "192.168.1.21", hosts: ["a.local"]), obs(ip: "192.168.1.22", hosts: ["b.local"]),
                 obs(ip: "192.168.1.23", hosts: ["c.local"])]
        let r = run(o, hostRecordsOn(oldU), on: newU)
        #expect(r.records.count == 4)
        #expect(r.records.allSatisfy { $0.identifiers.filter { $0.kind != .ip }.allSatisfy { $0.network.gatewayUDNs == ["uuid:new"] } })
    }

    @Test func threeTravellingHostsDoNotRetagWhenGatewayMACsDiffer() {
        let o = [obs(ip: "192.168.1.21", hosts: ["a.local"]), obs(ip: "192.168.1.22", hosts: ["b.local"]),
                 obs(ip: "192.168.1.23", hosts: ["c.local"])]
        let r = run(o, swapRecords())
        #expect(r.records.count == 8)
        #expect(r.records.filter { $0.identifiers.contains { $0.network == oldNet() } }.count == 5)
    }

    @Test func fewHitsAgainstAManyDeviceNetworkDoNotRetag() {
        let recs = (0..<6).map { rec(macs: ["3c:22:fb:00:01:0\($0)"], on: oldNet()) }
        let rows = [obs(ip: "192.168.1.21", macs: ["3c:22:fb:00:01:00"]), obs(ip: "192.168.1.22", macs: ["3c:22:fb:00:01:01"])]
        let r = run(rows, recs)
        #expect(r.records.filter { $0.identifiers.contains { $0.network == oldNet() } }.count == 6)
    }

    @Test func routerSwapWithTwoGlobalMACsRetags() {
        let r = run([obs(ip: "192.168.1.21", macs: [m1]), obs(ip: "192.168.1.22", macs: [m2])], swapRecords())
        #expect(r.records.count == 5)
        let off = r.records.first { values($0, .host) == ["off.local"] }!
        #expect(off.identifiers.allSatisfy { $0.network.gatewayMAC == "3c:aa:00:00:00:01" })
    }

    @Test func retagMovesWholeOldNetwork() {
        let r = run([obs(ip: "192.168.1.21", macs: [m1]), obs(ip: "192.168.1.22", macs: [m2])], swapRecords())
        let off = r.records.first { values($0, .host) == ["off.local"] }!
        #expect(off.identifiers.first?.network == net)
    }

    @Test func retagNeverMovesAddressEntries() {
        let r = run([obs(ip: "192.168.1.21", macs: [m1]), obs(ip: "192.168.1.22", macs: [m2])], swapRecords())
        #expect(r.records.first { $0.isAddressEntry }!.identifiers[0].network == oldNet())
    }

    @Test func routerSwapWithOneKnownHostDoesNotRetag() {
        let r = run([obs(hosts: ["a.local"])], swapRecords())
        #expect(r.records.count == 6)
        #expect(r.records.filter { $0.identifiers.contains { $0.network == oldNet() } }.count == 5)
    }

    @Test func retagIgnoresOwnPhoneRow() {
        let o = [obs(ip: "192.168.1.21", hosts: ["a.local"]), obs(ip: "192.168.1.22", hosts: ["b.local"]),
                 obs(ip: "192.168.1.23", hosts: ["c.local"], own: true)]
        let r = run(o, hostRecordsOn(oldU), on: newU)
        #expect(r.records.filter { $0.identifiers.contains { $0.network == oldU } }.count == 4)
    }

    // MARK: groups and suggestions

    @Test func groupRepairPromotesOldestMember() {
        let gone = UUID()
        var older = rec(id: UUID(uuidString: "00000000-0000-0000-0000-000000000009")!, first: t0 - 10)
        var newer = rec(id: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!, first: t0)
        older.linkID = gone
        newer.linkID = gone
        #expect(LANMatcher.repairGroups([older, newer]).allSatisfy { $0.linkID == older.id })
    }

    @Test func groupRepairTieBreaksByLowestID() {
        let gone = UUID()
        var a = rec(id: UUID(uuidString: "00000000-0000-0000-0000-000000000009")!)
        var b = rec(id: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!)
        a.linkID = gone
        b.linkID = gone
        #expect(LANMatcher.repairGroups([a, b]).allSatisfy { $0.linkID == b.id })
    }

    @Test func groupOfOneIsUnlinked() {
        var a = rec()
        a.linkID = UUID()
        #expect(LANMatcher.repairGroups([a])[0].linkID == nil)
        var solo = rec()
        solo.linkID = solo.id
        #expect(LANMatcher.repairGroups([solo])[0].linkID == nil)
    }

    @Test func healthyGroupIsUntouched() {
        var a = rec()
        a.linkID = a.id
        var b = rec()
        b.linkID = a.id
        #expect(LANMatcher.repairGroups([a, b]) == [a, b])
    }

    @Test func suggestableRules() {
        var a = rec()
        var b = rec()
        #expect(LANMatcher.isSuggestable(a, b))
        #expect(!LANMatcher.isSuggestable(a, a))
        a.keptSeparate = [b.id]
        #expect(!LANMatcher.isSuggestable(a, b) && !LANMatcher.isSuggestable(b, a))
        a.keptSeparate = []
        a.linkID = a.id
        b.linkID = a.id
        #expect(!LANMatcher.isSuggestable(a, b))
        #expect(LANMatcher.isSuggestable(a, rec()))
    }

    // MARK: review fixes

    @Test func namedHostHolderTakesOverTheUneditedMACOwner() {
        let holder = rec(hosts: ["tv.local"], name: "Living room TV")
        let owner = rec(macs: [m1], ips: ["192.168.1.20"])
        let o = obs(macs: [m1], hosts: ["tv.local"])
        let r = run([o], [holder, owner])
        #expect(r.records.count == 1)
        #expect(r.records[0].id == holder.id && r.records[0].userName == "Living room TV")
        #expect(values(r.records[0], .mac) == [m1] && values(r.records[0], .host) == ["tv.local"])
        #expect(r.bindings[o.rowID] == .record(holder.id))
    }

    @Test func editedAddressEntrySuggestionIsReEmittedOnLaterScans() {
        let entry = rec(ips: ["192.168.1.20"], name: "Printer")
        let first = run([obs(macs: [m1])], [entry])
        let second = run([obs(macs: [m1], at: t0 + 60)], first.records)
        #expect(second.records.count == 2)
        #expect(second.suggestions.count == 1)
    }

    @Test func twoRowsBoundToOneRecordUnionTheirIPs() {
        let a = rec(macs: [l1], hosts: ["pc.local"])
        let rows = [obs(ip: "192.168.1.21", macs: [l1], hosts: ["pc.local"]), obs(ip: "192.168.1.22", hosts: ["pc.local"])]
        for order in [rows, Array(rows.reversed())] {
            let r = run(order, [a])
            #expect(Set(values(r.records[0], .ip)) == ["192.168.1.21", "192.168.1.22"])
        }
    }

    @Test func addressRowOnEditedEntryKeepsTheIdentifiedRecordsIP() {
        let entry = rec(ips: ["192.168.1.30"], name: "Mine")
        let device = rec(macs: [m1], ips: ["192.168.1.30"])
        let r = run([obs(ip: "192.168.1.30", at: t0 + 5)], [entry, device])
        #expect(values(r.records.first { $0.id == device.id }!, .ip) == ["192.168.1.30"])
    }

    @Test func replacingAnEntryCarriesKeptSeparateAndNeverDangles() {
        var entry = rec(ips: ["192.168.1.20"])
        var other = rec(macs: [m2])
        entry.keptSeparate = [other.id]
        other.keptSeparate = [entry.id]
        let r = run([obs(macs: [m1])], [entry, other])
        let fresh = r.records.first { values($0, .mac) == [m1] }!
        let kept = r.records.first { $0.id == other.id }!
        #expect(fresh.keptSeparate == [other.id] && kept.keptSeparate == [fresh.id])
    }

    @Test func repairDropsDanglingKeptSeparate() {
        var a = rec()
        a.keptSeparate = [UUID()]
        #expect(LANMatcher.repairGroups([a])[0].keptSeparate.isEmpty)
    }

    @Test func holderLeftWithOnlyIPsIsDeleted() {
        let holder = rec(hosts: ["tv.local"], ips: ["192.168.1.99"])
        let owner = rec(macs: [m1])
        let r = run([obs(macs: [m1], hosts: ["tv.local"])], [holder, owner])
        #expect(r.records.count == 1 && r.records[0].id == owner.id)
    }

    @Test func retagDedupesIdentifiers() {
        var a = rec(macs: [m1], on: oldNet())
        a.identifiers.append(LANIdentifier(kind: .mac, value: m1, network: net))
        let b = rec(macs: [m2], on: oldNet())
        let r = run([obs(ip: "192.168.1.21", macs: [m1]), obs(ip: "192.168.1.22", macs: [m2])], [a, b])
        #expect(values(r.records.first { $0.id == a.id }!, .mac) == [m1])
    }

    @Test func reSeenLocalMACMovesToTheEnd() {
        let macs = (1...4).map { "02:11:22:33:44:0\($0)" }
        let a = rec(macs: macs, hosts: ["p.local"])
        let seen = run([obs(macs: [macs[0]], hosts: ["p.local"])], [a])
        #expect(values(seen.records[0], .mac) == [macs[1], macs[2], macs[3], macs[0]])
        let next = run([obs(macs: ["02:11:22:33:44:09"], hosts: ["p.local"])], seen.records)
        #expect(values(next.records[0], .mac) == [macs[2], macs[3], macs[0], "02:11:22:33:44:09"])
    }

    @Test func localMACCapIsPerNetwork() {
        let farMACs = (1...4).map { "02:11:22:33:55:0\($0)" }
        var a = rec(hosts: ["p.local"])
        a.identifiers += farMACs.map { LANIdentifier(kind: .mac, value: $0, network: far) }
        let r = run([obs(macs: [l1], hosts: ["p.local"])], [a])
        #expect(values(r.records[0], .mac).count == 5)
    }

    @Test func macHitsAreMeasuredAgainstRecordsThatCanHitByMAC() {
        let o = oldNet()
        let withMAC = (1...3).map { rec(macs: ["3c:22:fb:00:00:0\($0)"], on: o) }
        let apples = (1...7).map { rec(hosts: ["apple\($0).local"], on: o, name: "Apple \($0)") }
        let rows = (1...3).map { obs(ip: "192.168.1.2\($0)", macs: ["3c:22:fb:00:00:0\($0)"]) }
            + [obs(ip: "192.168.1.24", hosts: ["apple1.local"]), obs(ip: "192.168.1.25", hosts: ["apple2.local"])]
        let r = run(rows, withMAC + apples)
        #expect(r.records.count == 10)
        #expect(r.records.allSatisfy { $0.identifiers.filter { $0.kind != .ip }.allSatisfy { $0.network == net } })
        #expect(r.bindings[rows[3].rowID] == .record(apples[0].id) && r.bindings[rows[4].rowID] == .record(apples[1].id))
    }

    @Test func firstMACSightingOnAHostMatchDoesNotAnchorButTheNextScanDoes() {
        let bare = LANNetwork(subnet: "192.168.1.0/24")
        let a = rec(hosts: ["tv.local"], on: bare)
        let first = run([obs(macs: [m1], hosts: ["tv.local"])], [a])
        #expect(first.records[0].identifiers.first { $0.kind == .host }?.network == bare)
        let second = run([obs(macs: [m1], hosts: ["tv.local"], at: t0 + 60)], first.records)
        #expect(second.records[0].identifiers.first { $0.kind == .host }?.network.gatewayMAC == "3c:aa:00:00:00:01")
    }

    @Test func aStrangersHostMatchWithAPrivateMACDoesNotReAnchorAHomeRecord() {
        let bare = LANNetwork(subnet: "192.168.1.0/24")
        let visit = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:77")
        let mine = rec(hosts: ["macbook-pro.local"], on: bare, name: "My MacBook")
        let stranger = run([obs(macs: [l1], hosts: ["macbook-pro.local"])], [mine], on: visit)
        #expect(stranger.records.first { $0.id == mine.id }?.identifiers.first { $0.kind == .host }?.network == bare)
        let o = obs(hosts: ["macbook-pro.local"])
        let home = run([o], stranger.records)
        #expect(home.bindings[o.rowID] == .record(mine.id))
    }

    @Test func latestEditedHolderTakesTheOwner() {
        var older = rec(id: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!, hosts: ["tv.local"], name: "Old")
        var newer = rec(id: UUID(uuidString: "00000000-0000-0000-0000-000000000009")!, hosts: ["tv.local"], name: "New")
        older.lastSeen = t0
        newer.lastSeen = t0 + 100
        let owner = rec(macs: [m1])
        let o = obs(macs: [m1], hosts: ["tv.local"])
        let r = run([o], [older, newer, owner])
        #expect(r.bindings[o.rowID] == .record(newer.id))
        #expect(values(r.records.first { $0.id == older.id }!, .host) == ["tv.local"])
    }

    @Test func equallyRecentHoldersTieBreakByLowestID() {
        let low = rec(id: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!, hosts: ["tv.local"], name: "Low")
        let high = rec(id: UUID(uuidString: "00000000-0000-0000-0000-000000000009")!, hosts: ["tv.local"], name: "High")
        let owner = rec(macs: [m1])
        let o = obs(macs: [m1], hosts: ["tv.local"])
        #expect(run([o], [high, low, owner]).bindings[o.rowID] == .record(low.id))
    }

    @Test func rowBoundToALaterDoomedHolderIsRemapped() {
        let x = rec(hosts: ["tv.local"])
        let owner = rec(macs: [m1])
        let first = obs(ip: "192.168.1.21", hosts: ["tv.local"])
        let second = obs(ip: "192.168.1.22", macs: [m1], hosts: ["tv.local"])
        let r = run([first, second], [x, owner])
        let ids = Set(r.records.map(\.id))
        #expect(r.bindings[first.rowID] == .record(owner.id))
        #expect(r.bindings[second.rowID] == .record(owner.id))
        #expect(r.bindings.values.allSatisfy { if case .record(let id) = $0 { return ids.contains(id) } else { return true } })
    }

    @Test func rawNetworkValuesAreKeptForDisplay() {
        let r = run([obs(macs: ["3C-22-FB-00-00-01"], hosts: ["Lamp.local."])], [])
        let ids = r.records[0].identifiers
        #expect(ids.first { $0.kind == .host }?.value == "lamp.local")
        #expect(ids.first { $0.kind == .host }?.raw == "Lamp.local.")
        #expect(ids.first { $0.kind == .mac }?.raw == "3C-22-FB-00-00-01")
        let again = run([obs(macs: ["3C-22-FB-00-00-01"], hosts: ["Lamp.local."])], r.records)
        #expect(again.records == r.records)
    }

    // MARK: anchored networks

    @Test func onlyARouterIDOrWiFiNameAnchorsANetwork() {
        let bare = LANNetwork(subnet: "192.168.1.0/24")
        let udn = LANNetwork(subnet: "192.168.1.0/24", gatewayUDNs: ["uuid:a", "uuid:b"])
        let home = WiFiNetwork(ssid: "Home", bssid: "02:00:00:00:00:01"), homeOtherPoint = WiFiNetwork(ssid: "Home", bssid: "02:00:00:00:00:02")
        #expect(LANMatcher.anchored(net, nil, net, nil))
        #expect(LANMatcher.anchored(udn, nil, LANNetwork(subnet: "192.168.1.0/24", gatewayUDNs: ["uuid:b"]), nil))
        #expect(LANMatcher.anchored(bare, home, bare, homeOtherPoint))
        #expect(!LANMatcher.anchored(bare, nil, bare, nil))
        #expect(!LANMatcher.anchored(bare, home, bare, nil))
        #expect(!LANMatcher.anchored(bare, home, bare, WiFiNetwork(ssid: "Cafe")))
        #expect(!LANMatcher.anchored(bare, home, LANNetwork(subnet: "10.0.0.0/24"), home))
        // A different router outweighs an equal Wi-Fi name.
        #expect(!LANMatcher.anchored(net, home, LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:09"), home))
    }
}
