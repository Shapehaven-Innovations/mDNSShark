import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("Facts keep every differing value, and a cut is counted")
struct DeviceFactLimitTests {
    private func enrich(_ source: EnrichmentSource, _ facts: [DeviceFact?] = [], mac: String? = nil, maker: String? = nil, os: String? = nil,
                        guesses: [SourcedValue] = [], otherMACs: [String] = [], notKept: [DeviceFact.GroupID: Int] = [:]) -> DeviceEnrichment {
        DeviceEnrichment(mac: mac, manufacturer: maker, inferredOS: os, openPorts: [], source: source, facts: facts.compactMap { $0 },
                         guesses: guesses, otherMACs: otherMACs, notKept: notKept)
    }
    private func run(_ incoming: [DeviceEnrichment], mac: String? = nil, maker: String? = nil) -> EnrichedFields {
        merge(existing: EnrichedFields(mac: mac, manufacturer: maker, inferredOS: nil, openPorts: []), incoming: incoming)
    }
    private func notKept(_ fields: EnrichedFields, port: Int? = nil) -> [String] {
        fields.facts.filter { $0.appLabel == DeviceFact.notKept && $0.port == port }.map(\.value)
    }

    @Test func aLongValueSaysHowMuchWasCut() throws {
        let long = try #require(DeviceFact(label: "Title", value: String(repeating: "a", count: 5_000), source: .portBanner, port: 80))
        #expect(long.isCut && long.value.hasSuffix("… (cut at 4,096 of 5,000 characters)") && long.value.hasPrefix(String(repeating: "a", count: 4_096)))
        let whole = try #require(DeviceFact(label: "Title", value: String(repeating: "a", count: 4_096), source: .portBanner, port: 80))
        #expect(!whole.isCut && whole.value.count == 4_096)
    }

    @Test func twoMACsAreBothKept() {
        let arp = enrich(.arpTableLookup, mac: "02:00:5e:00:53:01"), netBIOS = enrich(.netBIOS, mac: "02:00:5e:00:53:02")
        for incoming in [[arp, netBIOS], [netBIOS, arp]] {
            let fields = run(incoming)
            #expect(fields.mac == "02:00:5e:00:53:01")
            #expect(fields.macs.map(\.value) == ["02:00:5e:00:53:01", "02:00:5e:00:53:02"] && fields.macs.map(\.source) == [.arpTableLookup, .netBIOS])
        }
        #expect(run([arp, enrich(.netBIOS, mac: "02-00-5E-00-53-01")]).macs.count == 1)
        #expect(run([enrich(.netBIOS, mac: "02:00:5e:00:53:02", otherMACs: ["02:00:5e:00:53:03"])]).macs.count == 2)
        // The address a TXT record gave is kept too.
        #expect(run([arp], mac: "02:00:5e:00:53:09").macs.map(\.value) == ["02:00:5e:00:53:01", "02:00:5e:00:53:09"])
    }

    @Test func makersAndSystemsOfEverySourceAreKept() {
        let ports = enrich(.portBanner, os: "Linux (likely)", guesses: [.init(value: "Linux (likely)", source: .portBanner, port: 80),
                                                                       .init(value: "RouterOS (likely)", source: .portBanner, port: 8080)])
        let fields = run([ports, enrich(.ssdpDescription, maker: "Acme")], maker: "Other")
        #expect(fields.inferredOS == "Linux (likely)" && fields.systems.map(\.port) == [80, 8080])
        #expect(fields.manufacturer == "Other" && fields.manufacturers.map(\.value) == ["Other", "Acme"])
    }

    @Test func sameLabelFromTwoAnswersIsKeptTwice() {
        func name(_ value: String, _ origin: String) -> DeviceFact? { DeviceFact(label: "Name", value: value, source: .ssdpDescription, origin: origin) }
        let two = run([enrich(.ssdpDescription, [name("Office TV", "port 49152")]), enrich(.ssdpDescription, [name("Media", "port 8200")])])
        #expect(two.facts.map(\.value) == ["Office TV", "Media"])
        #expect(run([enrich(.ssdpDescription, [name("Media", "port 8200"), name("Media", "port 8200")])]).facts.count == 1)
    }

    @Test func aFloodNeverPushesOutWhatFindingsRead() {
        let flood = enrich(.ssdpDescription, (0..<1_600).map { DeviceFact(label: "Field \($0)", value: "\($0)", source: .ssdpDescription) })
        let ports = enrich(.portBanner, [DeviceFact(label: DeviceFact.loginPage, value: "Password field", source: .portBanner, port: 80),
                                         DeviceFact(label: DeviceFact.legacySSH, value: "ssh-rsa", source: .portBanner, port: 22)])
        let results = [[flood, ports], [ports, flood]].map { run($0) }
        for fields in results {
            #expect(fields.facts.contains { $0.appLabel == DeviceFact.loginPage } && fields.facts.contains { $0.appLabel == DeviceFact.legacySSH })
            let kept = fields.facts.filter { $0.label.hasPrefix("Field ") }.count
            #expect(kept + 2 == DeviceFact.maxPerDevice && notKept(fields) == ["\(1_600 - kept) more values"])
        }
        #expect(results[0].facts == results[1].facts)
    }

    @Test func eachPortHasItsOwnLimits() {
        func headers(_ port: Int, _ count: Int) -> [DeviceFact?] {
            (0..<count).map { DeviceFact(label: "X-\($0)", value: "v", source: .portBanner, port: port, part: .header, isDeviceLabel: true) }
        }
        let page = (0..<300).map { DeviceFact(label: "Path", value: "/\($0)", source: .portBanner, port: 80, part: .page) }
        let fields = run([enrich(.portBanner, headers(80, 100) + page + headers(8_080, 5))])
        func count(_ port: Int, _ part: DeviceFact.Part) -> Int { fields.facts.filter { $0.port == port && $0.part == part }.count }
        #expect(count(80, .header) == 64 && count(80, .page) == 256 && notKept(fields, port: 80) == ["80 more values"])
        #expect(count(8_080, .header) == 5 && notKept(fields, port: 8_080).isEmpty)
    }

    @Test func aMainLabelKeepsEight() {
        let fields = run([enrich(.portBanner, (0..<20).map { DeviceFact(label: "Realm", value: "r\($0)", source: .portBanner, port: 80) })])
        #expect(fields.facts.filter { $0.label == "Realm" }.map(\.value) == (0..<8).map { "r\($0)" } && notKept(fields, port: 80) == ["12 more values"])
    }

    @Test func countsOfTwoSourcesAddUp() {
        let group = DeviceFact.GroupID(port: 80, source: nil, origin: nil)
        let fields = run([enrich(.portBanner, notKept: [group: 3]), enrich(.ssdpDescription, notKept: [group: 1])])
        #expect(notKept(fields, port: 80) == ["4 more values"])
        #expect(notKept(run([enrich(.portBanner, notKept: [group: 1])]), port: 80) == ["1 more value"])
    }

    @Test func aLabelTheDeviceChoseIsNoLabelOfTheApp() throws {
        let fact = try #require(DeviceFact(label: DeviceFact.loginPage, value: "x", source: .portBanner, port: 80, part: .header, isDeviceLabel: true))
        #expect(fact.appLabel == nil && !fact.isMain && fact.label == "Login page")
        #expect(try #require(DeviceFact(label: DeviceFact.loginPage, value: "x", source: .portBanner, port: 80)).isMain)
        // The same text under an app label is another fact.
        #expect(run([enrich(.portBanner, [fact, DeviceFact(label: DeviceFact.loginPage, value: "x", source: .portBanner, port: 80)])]).facts.count == 2)
    }

    // MARK: saving

    private func counts(_ facts: [DeviceFact]) -> Int {
        facts.filter { $0.appLabel == DeviceFact.notKept }.reduce(0) { $0 + (Int($1.value.filter(\.isNumber)) ?? 0) }
    }

    private func encodedSize(_ facts: [DeviceFact]) throws -> Int {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        return try encoder.encode(facts).count
    }

    @Test func aSavedListIsShorterAndItsCountsAddUp() {
        let folded = (0..<250).compactMap { DeviceFact(label: "F\($0)", value: "x", source: .portBanner, port: $0 % 2 == 0 ? 80 : 81, isDeviceLabel: true) }
        let title = [DeviceFact(label: "Title", value: "NAS", source: .portBanner, port: 80)].compactMap { $0 }
        let saved = DeviceFact.forSaving(folded, notKept: [.init(port: 80, source: nil): 30])
        #expect(saved.filter { $0.appLabel != DeviceFact.notKept }.count == 200 && counts(saved) == 80)
        let withTitle = DeviceFact.forSaving(folded + title, notKept: [:])
        #expect(withTitle.contains { $0.value == "NAS" } && counts(withTitle) == 51)
        #expect(DeviceFact.forSaving(title, notKept: [:]) == title)
    }

    @Test func theLargestSavedListStaysSmall() throws {
        // Slashes and quotes take two bytes in the file.
        let page = (0..<1_500).compactMap { DeviceFact(label: "F\($0)", value: String(repeating: "/", count: 4_096), source: .portBanner, port: 80, origin: "o") }
        let saved = DeviceFact.forSaving(page, notKept: [:])
        #expect(try encodedSize(saved) < 80_000 && counts(saved) + saved.count - 1 == 1_500)
        // Only when the main values alone are too long do the longest of them go.
        let main = (1...40).flatMap { port in [("Title", 4_000), ("Server", 20)].compactMap { DeviceFact(label: $0, value: String(repeating: "\"", count: $1), source: .portBanner, port: port) } }
        let kept = DeviceFact.forSaving(main + page, notKept: [:])
        #expect(try encodedSize(kept) < 90_000 && kept.filter { $0.label == "Server" }.count == 40 && !kept.contains { $0.label.hasPrefix("F") })
        #expect(counts(kept) + kept.filter { $0.appLabel != DeviceFact.notKept }.count == 1_580)
    }

    @Test func aFactOfEverySourceAndPartComesBackEqual() throws {
        for source in EnrichmentSource.allCases {
            for part in [DeviceFact.Part.other, .header, .page] {
                let fact = try #require(DeviceFact(label: "L", value: String(repeating: "é", count: part == .page ? 5_000 : 3), source: source, port: part == .header ? 80 : nil,
                                                   origin: part == .page ? "port 8200" : nil, part: part, isDeviceLabel: part == .header))
                #expect(try JSONDecoder().decode(DeviceFact.self, from: JSONEncoder().encode(fact)) == fact)
            }
        }
        // The names in the file must never change.
        let names = try EnrichmentSource.allCases.map { try String(data: JSONEncoder().encode([$0]), encoding: .utf8) ?? "" }
        #expect(names == ["ubiquitiDiscovery", "asusDiscovery", "jnapHnapDiscovery", "googleWifiDiscovery", "arpTableLookup", "ouiLookup", "netBIOS", "ssdpDescription",
                          "ssdpReply", "portBanner", "reverseDNS", "ttlGuess", "samsungTV"].map { "[\"\($0)\"]" })
        #expect(throws: (any Error).self) { try JSONDecoder().decode([EnrichmentSource].self, from: Data(#"["futureProbe"]"#.utf8)) }
    }
}
