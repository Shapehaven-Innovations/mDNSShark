import Testing
import Foundation
@testable import mDNSShark

@Suite("CVE-2026-114015 version rule")
struct OSAdvisoryRuleTests {
    private func v(_ major: Int, _ minor: Int, _ patch: Int) -> OperatingSystemVersion {
        OperatingSystemVersion(majorVersion: major, minorVersion: minor, patchVersion: patch)
    }

    private func advisory(_ version: OperatingSystemVersion, isPad: Bool = false, machine: String) -> OSAdvisoryRule.Advisory? {
        OSAdvisoryRule.advisory(version, isPad: isPad, machine: machine)
    }

    @Test("each iOS line against Apple's fixed build", arguments: [
        (17, 7, 11, OSAdvisoryRule.Status.affected, OSAdvisoryRule.Status.affected),
        (17, 7, 12, .affected, .fixed),
        (18, 7, 12, .affected, .affected),
        (18, 7, 13, .fixed, .fixed),
        (18, 7, 14, .fixed, .fixed),
        (18, 8, 0, .fixed, .fixed),
        (26, 7, 4, .affected, .affected),
        (26, 7, 5, .affected, .fixed),
        (27, 3, 0, .affected, .affected),
        (27, 3, 1, .fixed, .fixed),
        (27, 4, 0, .fixed, .fixed),
        (16, 7, 0, .unknown, .unknown),
        (19, 0, 0, .unknown, .unknown),
        (28, 0, 0, .unknown, .unknown)
    ])
    func statusTable(major: Int, minor: Int, patch: Int, iPhone: OSAdvisoryRule.Status, iPad: OSAdvisoryRule.Status) {
        #expect(OSAdvisoryRule.status(v(major, minor, patch), isPad: false) == iPhone)
        #expect(OSAdvisoryRule.status(v(major, minor, patch), isPad: true) == iPad)
    }

    @Test func findingIsNilUnlessAffected() {
        #expect(advisory(v(27, 3, 1), machine: "iPhone12,1") == nil)
        #expect(advisory(v(28, 0, 0), machine: "iPhone12,1") == nil)
        #expect(advisory(v(27, 3, 0), machine: "iPhone12,1") != nil)
    }

    @Test func modelClassFromMachineString() {
        for machine in ["iPhone11,2", "iPhone11,4", "iPhone11,6", "iPhone11,8"] {
            #expect(OSAdvisoryRule.modelClass(machine: machine) == .xsClass)
        }
        for machine in ["iPhone12,1", "iPhone17,3"] {
            #expect(OSAdvisoryRule.modelClass(machine: machine) == .iPhone11OrLater)
        }
        for machine in ["arm64", "x86_64", "iPad7,11", "iPhone10,3", "iPhone", ""] {
            #expect(OSAdvisoryRule.modelClass(machine: machine) == .unknown)
        }
        #expect(OSAdvisoryRule.fixedVersion(for: .xsClass) == "18.7.13")
        #expect(OSAdvisoryRule.fixedVersion(for: .iPhone11OrLater) == "27.3.1")
        #expect(OSAdvisoryRule.fixedVersion(for: .unknown) == nil)
    }

    @Test func cardTitleNamesOnlyThisModelsFix() {
        #expect(advisory(v(27, 3, 0), machine: "iPhone12,1")?.title == "Update to iOS 27.3.1")
        #expect(advisory(v(18, 7, 12), machine: "iPhone11,8")?.title == "Update to iOS 18.7.13")
        #expect(advisory(v(26, 7, 5), machine: "arm64")?.title == "Update iOS")
        #expect(advisory(v(26, 7, 4), isPad: true, machine: "iPad7,11")?.title == "Update iPadOS")
    }

    @Test("the second line names the CVE and where to update, for known and unknown models", arguments: ["iPhone12,1", "arm64"])
    func subtitleNamesCVEAndWhereToUpdate(machine: String) {
        let card = advisory(v(27, 3, 0), machine: machine)
        #expect(card?.subtitle == "CVE-2026-114015 · Update in Settings")
        #expect(card?.path == "Settings > General > Software Update")
    }

    @Test func detailsNameCVEAndEveryFixedVersion() throws {
        let phone = try #require(advisory(v(27, 3, 0), machine: "iPhone12,1")).details
        for text in ["iOS 27.3.0", "CVE-2026-114015", "18.7.13", "27.3.1"] { #expect(phone.contains(text)) }
        let pad = try #require(advisory(v(26, 7, 4), isPad: true, machine: "iPad7,11")).details
        for text in ["iPadOS 26.7.4", "CVE-2026-114015", "17.7.12", "18.7.13", "26.7.5", "27.3.1"] { #expect(pad.contains(text)) }
    }

    @Test func noFixWordingWhenTableSaysNoFix() throws {
        let card = try #require(OSAdvisoryRule.advisory(v(18, 7, 12), isPad: false, machine: "iPhone11,2", fixes: [.xsClass: nil]))
        #expect(card.title == "No iOS fix for this iPhone")
        #expect(card.subtitle == "CVE-2026-114015 · Tap to read more")
        #expect(card.details.hasSuffix("Apple has not released a fix for this model. Use only networks you trust until it does."))
        #expect(card.path == nil)
        #expect(!card.finding.recommendation.contains("install"))
    }

    @Test func findingFieldsAreSet() throws {
        let card = try #require(advisory(v(27, 3, 0), machine: "iPhone12,1"))
        let finding = card.finding
        #expect(finding.cveID == "CVE-2026-114015")
        #expect(finding.source == .thisPhone)
        #expect(finding.severity == .warning)
        #expect(finding.deviceID == OSAdvisoryRule.phoneDeviceID)
        #expect(finding.deviceName == "This iPhone")
        #expect(finding.title == card.title)
        #expect(finding.description == card.details)
        #expect(finding.referenceURL == OSAdvisoryRule.referenceURL)
        #expect(advisory(v(27, 3, 0), isPad: true, machine: "iPad7,11")?.finding.deviceName == "This iPad")
    }
}
