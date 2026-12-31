import Foundation
import Testing
@testable import DeviceFingerprint

/// The bundled rules, each with a value that matches and near misses that do not.
@Suite("Systems from received data")
struct RecognitionSystemTests {
    private func system(_ field: RecognitionEvidence.Field, _ value: String) -> Recognition.Answer? {
        var evidence = RecognitionEvidence()
        evidence.add(field, value)
        return RecognitionEngine.recognize(evidence).system
    }

    private func airplay(_ txt: [String: String], maker: String? = "Apple", type: String = "_airplay._tcp") -> Recognition.Answer? {
        var evidence = RecognitionEvidence()
        evidence.add(.manufacturer, maker)
        evidence.addService(type: type, name: "Den", txt: txt)
        return RecognitionEngine.recognize(evidence).system
    }

    @Test(arguments: [
        ("SSH-2.0-OpenSSH_10.0p1 Debian-7+deb13u4", "Debian 13"), ("SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3", "Debian 11"),
        ("SSH-2.0-OpenSSH_10.6p2 Debian-2", "Debian"),
        ("SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.10", "Ubuntu 16.04"), ("SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.7", "Ubuntu 18.04"),
        ("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13", "Ubuntu 20.04"), ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18", "Ubuntu 22.04"),
        ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", "Ubuntu 24.04"), ("SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3", "Ubuntu 26.04"),
        ("SSH-2.0-OpenSSH_10.5p1 Ubuntu-1ubuntu1", "Ubuntu 26.10"),
        ("SSH-2.0-OpenSSH_9.7p1 Ubuntu-7ubuntu4", "Ubuntu"), ("SSH-2.0-OpenSSH_9.60p1 Ubuntu-1", "Ubuntu"), ("SSH-2.0-OpenSSH_10.20p1 Ubuntu-1", "Ubuntu"),
        ("SSH-2.0-OpenSSH_10.0p2 Raspbian-7+deb13u4", "Raspberry Pi OS (Debian 13)"), ("SSH-2.0-OpenSSH_10.0p2 Raspbian-7", "Raspberry Pi OS"),
        ("SSH-2.0-OpenSSH_10.0p2 FreeBSD-20250801", "FreeBSD"), ("SSH-2.0-OpenSSH_for_Windows_9.5", "Windows")
    ]) func sshStates(line: String, expected: String) {
        let answer = system(.sshBanner, line)
        #expect(answer?.value == expected && answer?.certainty == .stated)
        #expect(answer?.reason.contains("SSH") == true)
    }

    @Test(arguments: ["SSH-2.0-OpenSSH_9.6", "SSH-2.0-dropbear", "SSH-2.0-OpenSSH_9.6 my-Debian-box", "SSH-2.0-OpenSSH_9.9 NotUbuntu-1", "Debian-7+deb13u4", ""])
    func sshThatNamesNothing(line: String) { #expect(system(.sshBanner, line) == nil) }

    @Test(arguments: [
        ("RouterOS/7.24.8UPnP/1.0 MikroTik UPnP/1.0", "RouterOS 7.24.8", true),
        ("Box UPnP/1.0 AVM FRITZ!Box 161.07.29", "FRITZ!OS 07.29", true),
        ("some thing UPnP/1.0 AVM FRITZ!WLAN Repeater 1750E 134.07.01", "FRITZ!OS 07.01", true),
        ("Box UPnP/1.0 AVM FRITZ!Box", "FRITZ!OS (likely)", false), ("Box UPnP/1.0 AVM FRITZ!Box 1.2", "FRITZ!OS (likely)", false),
        ("WebOS/1.0", "webOS (likely)", false), ("WebOS", "webOS (likely)", false), ("WebOS/4.0.0 UPnP/1.0", "webOS (likely)", false),
        ("Synology/DSM/192.0.2.5", "Synology DSM", true), ("Synology/DSM/nas-1", "Synology DSM", true)
    ]) func headers(header: String, expected: String, stated: Bool) {
        let answer = system(.serverHeader, header)
        #expect(answer?.value == expected && answer?.certainty == (stated ? .stated : .likely))
    }

    @Test(arguments: ["nginx", "WebOSX/1.0", "MyWebOS/1.0", "Synology", "Router OS/7.1", "UPnP/1.0 FRITZ!Box 161.07.29", "Linux/5.4 UPnP/1.0"])
    func headersThatNameNothing(header: String) { #expect(system(.serverHeader, header) == nil) }

    @Test func mikroTikSSH() {
        #expect(system(.sshBanner, "SSH-2.0-ROSSSH")?.value == "RouterOS (likely)")
        #expect(system(.sshBanner, "SSH-2.0-ROSSSHD") == nil)
    }

    @Test(arguments: [("QNAP NAS", "QTS or QuTS hero (likely)"), ("OpenWrt", "OpenWrt (likely)"), ("pfSense-58fb5b0b06777", "pfSense (likely)")])
    func certificates(subject: String, expected: String) {
        #expect(system(.certificateSubject, subject)?.value == expected)
        #expect(system(.certificateSubject, "my " + subject) == nil && system(.certificateSubject, subject + ".example.com") == nil)
        #expect(system(.title, subject) == nil)
    }

    @Test func homeAssistant() {
        func answer(_ txt: [String: String], type: String = "_home-assistant._tcp.") -> Recognition.Answer? {
            var evidence = RecognitionEvidence()
            evidence.addService(type: type, name: "Home", txt: txt)
            return RecognitionEngine.recognize(evidence).system
        }
        #expect(answer(["version": "2026.12.1"])?.value == "Home Assistant 2026.12.1")
        #expect(answer(["version": "2026 <b>"])?.value == "Home Assistant")
        #expect(answer([:])?.value == "Home Assistant" && answer([:])?.certainty == .stated)
        #expect(answer(["version": "2026.12.1"], type: "_http._tcp") == nil)
    }

    @Test(arguments: [
        ("Mac14,2", "605.1", "macOS 12 (likely)"), ("Mac14,2", "690.7.1", "macOS 13 (likely)"), ("iMac21,1", "775.3.1", "macOS 14 (likely)"),
        ("Mac14,2", "860.7.1", "macOS 15 (likely)"), ("Mac14,2", "960.13.25", "macOS 26 (likely)"), ("MacBookPro18,3", "1005.12.1", "macOS 27 (likely)"),
        ("AppleTV14,1", "830.6.1", "tvOS 18 (likely)"), ("AppleTV14,1", "600.8.41", "tvOS 15 (likely)"),
        ("AudioAccessory5,1", "935.7.1", "HomePod software 26 (likely)"), ("iPad14,1", "710.79.1", "iPadOS 17 (likely)")
    ]) func airPlayVersions(model: String, srcvers: String, expected: String) {
        #expect(AppleVersionTable.system(model: model, srcvers: srcvers) == expected)
        let answer = airplay(["model": model, "srcvers": srcvers])
        #expect(answer == Recognition.Answer(value: expected, certainty: .likely, reason: "Worked out from the AirPlay version it sent, \(srcvers)"))
        #expect(airplay(["am": model, "vs": srcvers], type: "_raop._tcp.") == answer)
    }

    @Test(arguments: [
        ("Mac14,2", "366.0"), ("Mac14,2", "377.40.00"), ("AppleTV3,2", "220.68"), ("AppleTV3,2", "860.7.1"), ("Mac14,2", "599.9"), ("Mac14,2", "1100.1"),
        ("Mac14,2", ""), ("Mac14,2", "x860"), ("Mac14,2", "860.7.1 <b>"), ("Mac14,2", "99999999999999999999999.1"), ("Mac14,2", "-860"),
        ("65QNED85", "860.7.1"), ("Watch7,1", "860.7.1"), ("RealityDevice14,1", "860.7.1"), ("", "860.7.1")
    ]) func airPlayVersionsThatSayNothing(model: String, srcvers: String) {
        #expect(AppleVersionTable.system(model: model, srcvers: srcvers) == nil)
        #expect(airplay(["model": model, "srcvers": srcvers]) == nil)
    }

    @Test func anotherMakerIsNoAppleSystem() {
        let txt = ["model": "Mac14,2", "srcvers": "860.7.1"]
        #expect(airplay(txt, maker: "LG Electronics") == nil && airplay(txt, maker: nil) == nil)
        // The model and the version must come from one record.
        var evidence = RecognitionEvidence()
        evidence.add(.manufacturer, "Apple")
        evidence.addService(type: "_airplay._tcp", name: "A", txt: ["model": "Mac14,2"])
        evidence.addService(type: "_airplay._tcp", name: "B", txt: ["srcvers": "860.7.1"])
        #expect(RecognitionEngine.recognize(evidence).system == nil)
    }

    @Test(arguments: ["Xserve", "Mac14,2", "MacBookPro16,2"]) func aFileServerPosingAsAMacIsNoMac(model: String) {
        for maker in ["Synology", "Apple", nil] {
            var evidence = RecognitionEvidence()
            evidence.add(.manufacturer, maker)
            evidence.addService(type: "_device-info._tcp", name: "nas", txt: ["model": model, "srcvers": "860.7.1"])
            evidence.addService(type: "_smb._tcp", name: "nas", txt: [:])
            #expect(RecognitionEngine.recognize(evidence).system == nil)
        }
    }

    @Test func aStatedSystemBeatsALikelyOne() {
        var evidence = RecognitionEvidence()
        evidence.add(.manufacturer, "Apple")
        evidence.addService(type: "_airplay._tcp", name: "Den", txt: ["model": "Mac14,2", "srcvers": "860.7.1"])
        evidence.add(.sshBanner, "SSH-2.0-ROSSSH")
        #expect(RecognitionEngine.recognize(evidence).system?.value == "macOS 15 (likely)")
        evidence.add(.serverHeader, "RouterOS/7.1UPnP/1.0")
        #expect(RecognitionEngine.recognize(evidence).system?.value == "RouterOS 7.1")
    }

    /// Values that name a product, by themselves and in the order of the notes.
    private static let products: [(field: RecognitionEvidence.Field, value: String, system: String)] = [
        (.certificateSubject, "pfSense-58fb5b0b06777", "pfSense (likely)"), (.certificateSubject, "QNAP NAS", "QTS or QuTS hero (likely)"),
        (.certificateSubject, "OpenWrt", "OpenWrt (likely)"), (.serverHeader, "Synology/DSM/nas-1", "Synology DSM"),
        (.serverHeader, "RouterOS/7.1UPnP/1.0", "RouterOS 7.1"), (.sshBanner, "SSH-2.0-ROSSSH", "RouterOS (likely)"),
        (.service, "_home-assistant._tcp", "Home Assistant"), (.serverHeader, "Box UPnP/1.0 AVM FRITZ!Box", "FRITZ!OS (likely)"),
        (.serverHeader, "WebOS/1.0", "webOS (likely)"), (.sshBanner, "SSH-2.0-OpenSSH_for_Windows_9.5", "Windows")
    ]
    private static let raspberry = [("SSH-2.0-OpenSSH_10.0p2 Raspbian-7+deb13u4", "Raspberry Pi OS (Debian 13)"), ("SSH-2.0-OpenSSH_10.0p2 Raspbian-7", "Raspberry Pi OS")]
    private static let distributions = [
        "SSH-2.0-OpenSSH_10.0p1 Debian-7+deb13u4", "SSH-2.0-OpenSSH_10.6p2 Debian-2", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20",
        "SSH-2.0-OpenSSH_9.7p1 Ubuntu-7ubuntu4", "SSH-2.0-OpenSSH_9.9 FreeBSD-20250801"
    ]

    /// The bundled rows as they are and reversed.
    private func inBothOrders(_ values: [(RecognitionEvidence.Field, String)]) throws -> Set<String?> {
        let rows = RecognitionTable.bundled.rows
        return try Set([rows, rows.reversed()].flatMap { rows in
            let table = try RecognitionTable(rows: rows)
            return [values, values.reversed()].map { values in
                var evidence = RecognitionEvidence()
                for (field, value) in values { evidence.add(field, value) }
                return RecognitionEngine.recognize(evidence, table: table).system?.value
            }
        })
    }

    @Test func aProductBeatsTheSystemUnderIt() throws {
        for product in Self.products {
            for line in Self.distributions + Self.raspberry.map(\.0) {
                #expect(try inBothOrders([(product.field, product.value), (.sshBanner, line)]) == [product.system], "\(product.system) \(line)")
            }
        }
        for (line, system) in Self.raspberry {
            for distribution in Self.distributions {
                #expect(try inBothOrders([(.sshBanner, line), (.sshBanner, distribution)]) == [system], "\(system) \(distribution)")
            }
        }
    }

    /// The AirPlay version ranks under a service of one platform and above a product header.
    @Test func theAirPlayVersionKeepsItsRank() {
        func mac(_ field: RecognitionEvidence.Field, _ value: String) -> String? {
            var evidence = RecognitionEvidence()
            evidence.add(.manufacturer, "Apple")
            evidence.addService(type: "_airplay._tcp", name: "Den", txt: ["model": "Mac14,2", "srcvers": "860.7.1"])
            evidence.add(field, value)
            return RecognitionEngine.recognize(evidence).system?.value
        }
        #expect(mac(.service, "_home-assistant._tcp") == "Home Assistant")
        #expect(mac(.sshBanner, "SSH-2.0-OpenSSH_10.0p1 Debian-7+deb13u4") == "Debian 13")
        #expect(mac(.sshBanner, "SSH-2.0-OpenSSH_9.9 FreeBSD-20250801") == "FreeBSD")
        #expect(mac(.certificateSubject, "QNAP NAS") == "macOS 15 (likely)")
        #expect(mac(.title, "x") == "macOS 15 (likely)")
    }
}
