import Testing
import Foundation
import PDFKit
@testable import mDNSShark

@Suite("PDF security report") struct SecurityReportPDFTests {
    static func report(devices: Int, long: Bool = false) -> SecurityReport {
        let groups = (0..<devices).map { n in
            let name = "device-\(n).local · 192.168.1.\(n + 2)"
            let finding = SecurityFinding(deviceID: UUID(), deviceName: name, deviceIcon: "tv", severity: [.critical, .warning, .informational][n % 3],
                                          title: "Example Finding", description: String(repeating: "A service answered on this port. ", count: long ? 200 : 3),
                                          recommendation: "Turn it off if it is unused.", source: .portRule)
            return SecurityReport.Group(deviceName: name, rawName: nil, findings: [finding])
        }
        return SecurityReport(generatedAt: Date(timeIntervalSince1970: 1_800_000_000), scannedAt: nil, threatData: "CISA exploit data: bundled.", vendorCount: 19,
                              nvdVendorCount: 10, coverage: ScanCoverage(checked: devices, notProbed: 0), vulnerableDevices: devices, groups: groups)
    }

    private func pages(_ report: SecurityReport, size: CGSize = SecurityReportPDF.a4) throws -> [String] {
        let document = try #require(PDFDocument(data: SecurityReportPDF.data(report, pageSize: size)))
        // Wrapped lines come back as separate lines.
        return (0..<document.pageCount).map { (document.page(at: $0)?.string ?? "").components(separatedBy: .whitespacesAndNewlines).joined(separator: " ") }
    }

    @Test func securityReportPDFCarriesVendorDisclaimerOnFirstPage() throws {
        let pages = try pages(Self.report(devices: 1))
        #expect(pages.count == 1)
        #expect(pages[0].contains("does not confirm a specific vulnerability"))
        #expect(pages[0].contains("1 device checked."))
    }

    @Test(arguments: [SecurityReportPDF.a4, SecurityReportPDF.letter])
    func fortyFindingsSpanMoreThanOnePageAndEveryDeviceNameAppears(size: CGSize) throws {
        let pages = try pages(Self.report(devices: 40), size: size)
        #expect(pages.count > 1)
        let all = pages.joined(separator: " ")
        for n in 0..<40 { #expect(all.contains("device-\(n).local · 192.168.1.\(n + 2)")) }
        // PDFKit guesses columns from these repeated lines and can split one, so count a word that only ends a recommendation.
        #expect(all.components(separatedBy: "unused.").count == 41)
    }

    @Test func pageFooterNumbersPages() throws {
        let pages = try pages(Self.report(devices: 40))
        for (index, page) in pages.enumerated() { #expect(page.contains("Page \(index + 1) of \(pages.count)")) }
    }

    @Test func headingsNeverEndAPage() throws {
        for devices in 10..<24 {
            for page in try pages(Self.report(devices: devices)) {
                let body = page.replacing(/Page \d+ of \d+/, with: "").trimmingCharacters(in: .whitespaces)
                #expect(!body.hasSuffix("Example Finding"))
            }
        }
    }

    @Test func aFindingLongerThanAPageStillEnds() throws {
        let pages = try pages(Self.report(devices: 2, long: true))
        #expect(pages.count > 2)
        #expect(pages.last?.contains("not uploaded anywhere") == true)
    }

    @Test func aCleanReportSaysWhatWasChecked() throws {
        var report = Self.report(devices: 0)
        report.coverage = ScanCoverage(checked: 12, notProbed: 2)
        #expect(try pages(report)[0].contains("No findings on the 12 devices checked."))
    }
}
