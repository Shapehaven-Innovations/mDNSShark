import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("Every value of a structured reply is read")
struct LeavesTests {
    private func read(_ xml: String) -> Leaves { XMLLeaves.read(Data(xml.utf8)) }

    @Test func aRepeatedNameCarriesItsIndex() {
        let leaves = read("<r><a>1</a><a>2</a><b><a>3</a></b>x<c/></r>")
        #expect(leaves.kept == [Leaf(path: ["r", "a"], value: "1"), Leaf(path: ["r", "a[1]"], value: "2"), Leaf(path: ["r", "b", "a"], value: "3"),
                                Leaf(path: ["r", "c"], value: ""), Leaf(path: ["r"], value: "x")])
        #expect(leaves.kept.map(\.name) == ["a", "a", "a", "c", "r"] && leaves.incomplete == nil)
    }

    @Test func theLimitIsCounted() {
        let many = read("<r>" + (0..<310).map { "<a>\($0)</a>" }.joined() + "</r>")
        #expect(many.kept.count == 300 && many.more == 10 && many.incomplete == "300 fields kept, 10 more")
        #expect(read("<r>" + (0..<310).map { "<a>\($0)</a>" }.joined()).incomplete == "300 fields kept, 10 more, Ends early")
    }

    @Test func whatIsNotXMLHasNoValues() {
        #expect(read("not xml at all").kept.isEmpty && read("").kept.isEmpty && !read("<r><a>1</a>").isComplete)
        #expect(XMLLeaves.read(Data("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r><a>Caf".utf8) + Data([0xE9]) + Data("</a></r>".utf8)).kept.first?.value == "Café")
        #expect(XMLLeaves.read("<r><a>A &amp; B</a></r>".data(using: .utf16) ?? Data()).kept.first?.value == "A & B")
    }

    /// Expanded, the entities would be 10^30 characters, and quadratic work on these sizes runs into the limit.
    @Test(.timeLimit(.minutes(1))) func hostileRepliesEnd() {
        var bomb = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY a0 \"ha\">"
        for level in 1...30 { bomb += "<!ENTITY a\(level) \"" + String(repeating: "&a\(level - 1);", count: 10) + "\">" }
        #expect(read(bomb + "]><r><a>&a30;</a></r>").kept.allSatisfy { $0.value.count < 100 })
        #expect(read("<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/hosts\">]><r><a>&x;</a></r>").kept.allSatisfy { $0.value == "&x;" })
        #expect(read("<r>" + String(repeating: "<a>1</a>", count: 30_000) + "</r>").more == 29_700)
        #expect(!read(String(repeating: "<a>", count: 80_000)).isComplete)
        #expect(read("<r>" + String(repeating: "&", count: 250_000) + "</r>").kept.first?.value.count == 250_000)
    }

    @Test func aNameTheDeviceChoseDrivesNothing() {
        let facts = read("<r><Server>x</Server><Name>y</Name><known>z</known><none/></r>").kept.facts(source: .ssdpDescription, origin: "port 80", known: [["r", "known"]])
        #expect(facts.map { "\($0.label): \($0.value)" } == ["Server: x", "Name: y", "none: (empty)"])
        #expect(facts.allSatisfy { $0.isDeviceLabel && $0.appLabel == nil && $0.origin == "port 80" })
    }

    @Test func eachDeviceKeepsItsOwnValues() throws {
        let xml = "<root><specVersion><major>1</major></specVersion><device><deviceList><device><friendlyName>A</friendlyName><serialNumber>1</serialNumber></device>"
            + "<device><friendlyName>B</friendlyName><serialNumber>2</serialNumber></device></deviceList><friendlyName>Root</friendlyName><serialNumber>0</serialNumber></device></root>"
        let info = try #require(SSDPDeviceDescription.parse(Data(xml.utf8)))
        #expect(info.devices.map { $0.map(\.value) } == [["Root", "0"], ["A", "1"], ["B", "2"]] && info.others.map(\.name) == ["major"])
        #expect(info.friendlyName == "Root" && info.serialNumber == "0")
    }
}
