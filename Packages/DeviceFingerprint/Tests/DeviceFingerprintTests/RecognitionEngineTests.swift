import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("Recognition engine")
struct RecognitionEngineTests {
    private static func rule(_ conditions: String, _ system: String, _ certainty: String = "stated", _ strength: String = "ownProtocol") -> String {
        #"{"all":[\#(conditions)],"system":"\#(system)","certainty":"\#(certainty)","strength":"\#(strength)","reason":"\#(strength)","source":"https://example.com","testedOnHardware":false}"#
    }
    private static func row(_ id: String, _ rules: [String], extra: String = "") -> String { #"{"id":"\#(id)"\#(extra),"rules":[\#(rules.joined(separator: ","))]}"# }
    private static func table(_ rows: [String]) throws -> RecognitionTable { try RecognitionTable(json: Data(#"{"rows":[\#(rows.joined(separator: ","))]}"#.utf8)) }

    private static let router = row("router", [rule(#"{"field":"serverHeader","regex":"^RouterOS/(\\S*?)(?:UPnP/|\\s|$)"}"#, "RouterOS $1")])
    private static let linux = row("linux", [rule(#"{"field":"serverHeader","prefix":"linux"}"#, "Linux", "likely", "generic")])
    private static let camera = row("camera", [rule(#"{"field":"service","equals":"_cam._tcp"},{"field":"txt:_cam._tcp:md","prefix":"C"}"#, "CamOS (Rel)", "likely", "model")],
                                    extra: #","type":"camera","name":"Example Cam""#)

    private func evidence(_ headers: [String]) -> RecognitionEvidence {
        var e = RecognitionEvidence()
        for header in headers { e.add(.serverHeader, header) }
        return e
    }
    private func recognize(server: String) throws -> Recognition {
        RecognitionEngine.recognize(evidence([server]), table: try Self.table([Self.router, Self.linux]))
    }

    @Test func aStatedVersionIsShown() throws {
        let system = try recognize(server: "RouterOS/7.24.8UPnP/1.0 MikroTik UPnP/1.0").system
        #expect(system == Recognition.Answer(value: "RouterOS 7.24.8", certainty: .stated, reason: "ownProtocol"))
        #expect(try recognize(server: "routeros/7.1 x").system?.value == "RouterOS 7.1")
    }

    @Test func hostileTextIsNoVersion() throws {
        let long = String(repeating: "9", count: 5000)
        for bad in ["\u{202E}evil UPnP/1.0", long, long + "UPnP/1.0", "7\u{0}1", "7\u{0661}", "v7", "", "7\u{1B}[31m UPnP/1.0"] {
            #expect(try recognize(server: "RouterOS/" + bad).system?.value == "RouterOS", "\(bad.prefix(20))")
        }
        #expect(try recognize(server: "RouterOS/" + String(repeating: "9", count: 40)).system?.value == "RouterOS " + String(repeating: "9", count: 40))
        #expect(try recognize(server: "RouterOS/" + String(repeating: "9", count: 41)).system?.value == "RouterOS")
    }

    @Test func theVersionIsDroppedInsideBrackets() {
        #expect(RecognitionEngine.fill("Pi OS (Debian $1)", version: nil) == "Pi OS (Debian)")
        #expect(RecognitionEngine.fill("Pi OS (Debian $1)", version: "13") == "Pi OS (Debian 13)")
    }

    @Test func noEvidenceGivesNothing() throws {
        #expect(RecognitionEngine.recognize(RecognitionEvidence()) == Recognition())
        #expect(try recognize(server: "nginx") == Recognition())
    }

    @Test func theStrongerRuleWinsInBothOrders() throws {
        for rows in [[Self.router, Self.linux], [Self.linux, Self.router]] {
            for headers in [["Linux/5.4", "RouterOS/7.1"], ["RouterOS/7.1", "Linux/5.4"]] {
                #expect(RecognitionEngine.recognize(evidence(headers), table: try Self.table(rows)).system?.value == "RouterOS 7.1")
            }
        }
    }

    @Test func aTieGoesToTheFirstRowIDThenTheFirstRule() throws {
        let any = #"{"field":"title","prefix":"x"}"#
        let b = Self.row("b", [Self.rule(any, "B")]), a = Self.row("a", [Self.rule(any, "A1"), Self.rule(any, "A2")])
        var e = RecognitionEvidence()
        e.add(.title, "xyz")
        for rows in [[a, b], [b, a]] { #expect(RecognitionEngine.recognize(e, table: try Self.table(rows)).system?.value == "A1") }
    }

    @Test func allConditionsMustHold() throws {
        let table = try Self.table([Self.camera])
        var e = RecognitionEvidence()
        e.addService(type: "_cam._tcp", name: "x", txt: ["md": "D1"])
        #expect(RecognitionEngine.recognize(e, table: table) == Recognition())
        e.addService(type: "_CAM._tcp.", name: "y", txt: ["MD": "c1"])
        let answer = RecognitionEngine.recognize(e, table: table)
        #expect(answer.type?.value == "camera" && answer.name?.value == "Example Cam")
        #expect(answer.system == Recognition.Answer(value: "CamOS (Rel) (likely)", certainty: .likely, reason: "model"))
    }

    @Test func likelyIsSaidOnce() throws {
        let row = Self.row("a", [Self.rule(#"{"field":"title","equals":"x"}"#, "A (likely)", "likely")])
        var e = RecognitionEvidence()
        e.add(.title, "X")
        #expect(RecognitionEngine.recognize(e, table: try Self.table([row])).system?.value == "A (likely)")
    }

    @Test func arrivalOrderChangesNothing() throws {
        let table = try Self.table([Self.router, Self.linux, Self.camera])
        var headers = ["RouterOS/7.2", "RouterOS/7.1", "RouterOS/x", "Linux/5", "nginx"]
        var services = [("_cam._tcp", ["md": "C1"]), ("_cam._tcp", ["md": "X"]), ("_http._tcp", [:])]
        func result() -> Recognition {
            var e = evidence(headers)
            for service in services { e.addService(type: service.0, name: "n", txt: service.1) }
            return RecognitionEngine.recognize(e, table: table)
        }
        let first = result()
        #expect(first.system?.value == "RouterOS 7.1" && first.type?.value == "camera")
        for _ in 0..<20 {
            headers.shuffle()
            services.shuffle()
            #expect(result() == first)
        }
    }

    /// A pattern anchored at the end must not match where a long value was cut.
    @Test func aCutValueDoesNotLookWhole() throws {
        let table = try Self.table([Self.row("a", [Self.rule(#"{"field":"title","regex":"([\\d.]+)$"}"#, "A $1")])])
        var e = RecognitionEvidence()
        e.add(.title, String(repeating: "x", count: 505) + " 1.2.3.4.5.6.7.8")
        #expect(RecognitionEngine.recognize(e, table: table) == Recognition())
    }
}
