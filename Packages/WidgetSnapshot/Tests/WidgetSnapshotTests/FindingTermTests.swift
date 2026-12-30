import Testing
import WidgetSnapshot

@Suite("Finding terms")
struct FindingTermTests {
    @Test("counts read as words") func counts() {
        #expect(FindingTerm.warning.count(1) == "1 warning" && FindingTerm.warning.count(0) == "0 warnings")
        #expect(FindingTerm.critical.count(2) == "2 critical" && FindingTerm.informational.count(3) == "3 informational")
        #expect(FindingTerm.advisory.count(1) == "1 advisory" && FindingTerm.advisory.count(2) == "2 advisories")
        #expect(FindingTerm.warning.devices(16) == "16 warning" && FindingTerm.noFindings.devices(2) == "2 no findings")
    }

    @Test("no two terms share a name") func distinct() {
        #expect(Set(FindingTerm.allCases.map(\.label)).count == FindingTerm.allCases.count)
    }
}
