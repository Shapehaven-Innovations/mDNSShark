import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("OS inference")
struct OSInferenceTests {
    private func service(_ type: String, _ name: String = "x", _ txt: [String: String] = [:]) -> OSEvidence.Service {
        OSEvidence.Service(type: type, name: name, txt: txt)
    }

    @Test(arguments: [
        ("MacBookPro16,2", "macOS (likely)"), ("Mac16,13", "macOS (likely)"), ("iPad14,1", "iPadOS (likely)"), ("AppleTV14,1", "tvOS (likely)"),
        ("AudioAccessory5,1", "HomePod software (likely)")
    ]) func appleModels(model: String, os: String) {
        let airplay = service("_airplay._tcp.", "Den", ["model": model])
        #expect(OSInference.os(for: OSEvidence(manufacturer: "Apple", services: [airplay])) == os)
        // A file server that advertises a Mac model is not a Mac.
        #expect(OSInference.os(for: OSEvidence(manufacturer: "Synology", services: [service("_device-info._tcp", "nas", ["model": model])])) == nil)
        #expect(OSInference.os(for: OSEvidence(manufacturer: "Sonos", services: [airplay])) == nil)
    }

    @Test func appleVersionIsShownOnlyWhenSent() {
        let tv = service("_airplay._tcp", "TV", ["model": "AppleTV14,1", "osvers": "18.2"])
        #expect(OSInference.os(for: OSEvidence(manufacturer: "Apple", services: [tv])) == "tvOS 18.2")
        let odd = service("_airplay._tcp", "TV", ["model": "AppleTV14,1", "osvers": "18 <b>"])
        #expect(OSInference.os(for: OSEvidence(manufacturer: "Apple", services: [odd])) == "tvOS (likely)")
    }

    @Test func oldAppleTVModelsAreOftenAnotherReceiver() {
        let receiver = service("_airplay._tcp", "Den", ["model": "AppleTV3,2", "osvers": "8.4.4"])
        #expect(OSInference.os(for: OSEvidence(manufacturer: "Apple", services: [receiver])) == nil)
    }

    @Test func televisions() {
        let lg = OSEvidence(manufacturer: "LG", serverHeaders: ["Linux/5.4.1-2.pine, UPnP/1.0"], productNames: ["[LG] webOS TV X"])
        #expect(OSInference.os(for: lg) == "webOS (LG, Linux-based, likely)")
        let sony = OSEvidence(manufacturer: "Sony", services: [service("_androidtvremote2._tcp")], serverHeaders: ["Android/1.6 UPnP/1.0"])
        #expect(OSInference.os(for: sony) == "Android TV or Google TV (likely)")
        #expect(OSInference.os(for: OSEvidence(services: [service("_amzn-wplay._tcp")])) == "Fire OS or Vega OS (likely)")
    }

    @Test(arguments: [
        ("OpenWRT/19.07-SNAPSHOT UPnP/1.1 MiniUPnPd/2.2.0", "OpenWrt 19.07-SNAPSHOT"), ("Roku/14.5.4 UPnP/1.0", "Roku OS 14.5.4"),
        ("Linux/5.4.268, UPnP/1.0", "Linux 5.4.268"), ("Linux, UPnP/1.0, Private Upnp SDK", "Linux (embedded, likely)"),
        ("Android/1.6 UPnP/1.0", "Android (likely)"), ("Microsoft-IIS/10.0", "Windows (likely)")
    ]) func serverHeaders(header: String, os: String) {
        #expect(OSInference.os(for: OSEvidence(serverHeaders: [header])) == os)
    }

    @Test(arguments: [
        ("iPhone-1120.lan", "iOS (likely)"), ("Sams-iPhone.local.", "iOS (likely)"), ("Den-iPad.local.", "iPadOS (likely)"), ("Mac-1029.lan", "macOS (likely)"),
        ("Watch.lan", "watchOS (likely)"), ("DESKTOP-1A2B3C4.lan", "Windows (likely)"), ("Android_1.local", "Android (likely)"),
        ("Galaxy-Tab-S9.lan", "Android (likely)"), ("Galaxy-Watch6.lan", "Wear OS (likely)"),
        ("Sam-s-S23.lan", "Android (likely)"), ("Sam-s-Z-Fold5.lan", "Android (likely)")
    ]) func hostNames(name: String, os: String) {
        #expect(OSInference.os(for: OSEvidence(hostNames: [name])) == os)
    }

    @Test(arguments: ["", "192.168.1.20", "mac-printer.lan", "watchdog.lan", "desktop.lan", "laptop-sam.lan", "NAS.lan", "macro.lan", "s23.lan", "Sam-s-S230.lan", "Sam-s-NAS.lan"])
    func namesThatSayNothing(name: String) { #expect(HostNameHint(name) == nil) }
}

@Suite("Reverse DNS packet")
struct ReverseDNSPacketTests {
    private func reply(_ rdata: [UInt8], code: UInt8 = 0, answers: UInt8 = 1) -> Data {
        var data = ReverseDNSPacket.query(ipv4: "192.0.2.7", id: 0x1234)!
        data[2] = 0x81
        data[3] = 0x80 | code
        data[7] = answers
        if answers > 0 { data.append(contentsOf: [0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, UInt8(rdata.count)] + rdata) }
        return data
    }

    @Test func questionReversesTheAddress() {
        let data = ReverseDNSPacket.query(ipv4: "192.0.2.7", id: 0x1234)!
        #expect(String(bytes: data[12...], encoding: .utf8)?.hasPrefix("\u{1}7\u{1}2\u{1}0\u{3}192\u{7}in-addr\u{4}arpa") == true)
        for bad in ["", "1.2.3", "1.2.3.4.5", "300.1.1.1", "fe80::1", "1..2.3"] { #expect(ReverseDNSPacket.query(ipv4: bad, id: 1) == nil) }
    }

    @Test func readsTheName() {
        let name = [UInt8(5)] + Array("Watch".utf8) + [3] + Array("lan".utf8) + [0]
        #expect(ReverseDNSPacket.answer(from: reply(name), id: 0x1234) == .name("Watch.lan"))
        #expect(ReverseDNSPacket.answer(from: reply(name), id: 0x9999) == nil)
        #expect(ReverseDNSPacket.answer(from: reply([], code: 3, answers: 0), id: 0x1234) == ReverseDNSPacket.Answer.none)
        #expect(ReverseDNSPacket.answer(from: reply([], code: 2, answers: 0), id: 0x1234) == ReverseDNSPacket.Answer.none)
        #expect(ReverseDNSPacket.answer(from: reply([], answers: 0), id: 0x1234) == ReverseDNSPacket.Answer.none)
    }

    @Test func aWildcardIsNoName() {
        let wildcard = [UInt8(1)] + Array("*".utf8) + [3] + Array("lan".utf8) + [0]
        #expect(ReverseDNSPacket.answer(from: reply(wildcard), id: 0x1234) == ReverseDNSPacket.Answer.none)
    }

    @Test func brokenPacketsNeverCrash() {
        let loop = reply([0xC0, 40])
        for id in 0..<loop.count { _ = ReverseDNSPacket.answer(from: loop.prefix(id), id: 0x1234) }
        let selfPointer = UInt8(ReverseDNSPacket.query(ipv4: "192.0.2.7", id: 1)!.count + 12)
        #expect(ReverseDNSPacket.answer(from: reply([0xC0, selfPointer]), id: 0x1234) == ReverseDNSPacket.Answer.none)
        for seed in 0..<400 {
            var bytes = [UInt8](loop)
            bytes[2 + seed % (bytes.count - 2)] = UInt8(truncatingIfNeeded: seed &* 37)
            _ = ReverseDNSPacket.answer(from: Data(bytes), id: 0x1234)
        }
    }
}
