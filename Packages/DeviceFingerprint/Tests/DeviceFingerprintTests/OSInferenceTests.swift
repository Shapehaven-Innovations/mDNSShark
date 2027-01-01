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
