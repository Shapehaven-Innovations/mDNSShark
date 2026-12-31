import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("Recognition table")
struct RecognitionTableTests {
    private let table = RecognitionTable.bundled
    private var rules: [(row: String, rule: RecognitionTable.Rule)] { table.rows.flatMap { row in row.rules.map { (row.id, $0) } } }

    @Test func theBundledFileLoads() throws {
        let url = try #require(Bundle.module.url(forResource: "recognition", withExtension: "json"))
        let read = try RecognitionTable(json: Data(contentsOf: url))
        #expect(!read.rows.isEmpty && read.rows.count == table.rows.count)
    }

    @Test func rowsAreUniqueAndSaySomething() {
        #expect(Set(table.rows.map(\.id)).count == table.rows.count)
        for row in table.rows {
            #expect(!row.id.isEmpty && !row.rules.isEmpty, "\(row.id)")
            #expect(row.type != nil || row.name != nil || row.rules.allSatisfy { $0.system != nil }, "\(row.id)")
            if let type = row.type { #expect(DeviceKind(rawValue: type) != nil, "\(row.id)") }
        }
    }

    @Test func everyRuleHasASourceAndAReason() {
        for (row, rule) in rules {
            #expect(rule.source.hasPrefix("https://") && URL(string: rule.source)?.host != nil, "\(row)")
            #expect(!rule.reason.isEmpty, "\(row)")
        }
    }

    @Test func everyConditionReadsAKnownFieldOnce() throws {
        for (row, rule) in rules {
            #expect(!rule.all.isEmpty, "\(row)")
            for condition in rule.all {
                #expect(RecognitionTable.Target(condition.field) != nil, "\(row) \(condition.field)")
                #expect([condition.equals, condition.prefix, condition.regex].compactMap { $0 }.count == 1, "\(row)")
                if let regex = condition.regex { _ = try NSRegularExpression(pattern: regex) }
            }
        }
    }

    @Test func aVersionComesFromExactlyOneCaptureGroup() throws {
        for (row, rule) in rules {
            let groups = try rule.all.compactMap(\.regex).map { try NSRegularExpression(pattern: $0).numberOfCaptureGroups }.reduce(0, +)
            #expect(groups == (rule.system?.contains("$1") == true ? 1 : 0), "\(row)")
        }
    }

    @Test(arguments: [
        "", "{", "[]", #"{"rows":[{"id":"a"}]}"#,
        // An unknown field, no test, two tests, a broken pattern, no condition and an unknown strength.
        file(#"{"field":"colour","equals":"x"}"#), file(#"{"field":"txt:_a._tcp","equals":"x"}"#), file(#"{"field":"title"}"#),
        file(#"{"field":"title","equals":"x","prefix":"x"}"#), file(#"{"field":"title","regex":"("}"#), file(""),
        file(#"{"field":"title","equals":"x"}"#, strength: "huge")
    ]) func brokenJSONThrows(json: String) {
        #expect(throws: (any Error).self) { try RecognitionTable(json: Data(json.utf8)) }
    }

    @Test func fieldsParse() {
        #expect(RecognitionTable.Target("sshBanner") == .field(.sshBanner))
        #expect(RecognitionTable.Target("txt:_a-b._tcp:md") == .txt(service: "_a-b._tcp", key: "md"))
        #expect(RecognitionTable.Target("txt::md") == nil && RecognitionTable.Target("SSHBANNER") == nil)
    }

    @Test func evidenceKeepsEveryInstanceOfAService() {
        var evidence = RecognitionEvidence()
        #expect(evidence.isEmpty)
        evidence.addService(type: "_http._tcp.", name: "One", txt: ["path": "/a"])
        evidence.addService(type: "_http._tcp", name: "Two", txt: ["path": "/b"])
        evidence.add(.title, nil)
        evidence.add(.title, "")
        #expect(evidence.values == [.service: ["_http._tcp", "_http._tcp"], .instance: ["One", "Two"]])
        #expect(evidence.txt == ["_http._tcp": [["path": "/a"], ["path": "/b"]]])
        #expect(!evidence.isEmpty)
    }

    private static func file(_ condition: String, strength: String = "model") -> String {
        #"{"rows":[{"id":"a","rules":[{"all":[\#(condition)],"system":"A","certainty":"likely","strength":"\#(strength)","reason":"r","source":"https://example.com","testedOnHardware":false}]}]}"#
    }
}
