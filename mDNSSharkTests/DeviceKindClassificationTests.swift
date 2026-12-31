import Foundation
import Testing
import DeviceFingerprint
@testable import mDNSShark

struct DeviceKindClassificationTests {
    private func device(manufacturer: String? = nil, gateway: Bool = false, services: [BonjourService]) -> DiscoveredDevice {
        var d = DiscoveredDevice(hostname: "x", ipAddress: "203.0.113.70", manufacturer: manufacturer, bonjourServices: services)
        d.isDefaultGateway = gateway
        return d
    }

    private func service(_ type: String, _ name: String = "svc", _ txt: [String: String] = [:]) -> BonjourService {
        BonjourService(serviceType: type, serviceName: name, port: 1, txtRecords: txt)
    }

    private let sonosFeatures = "0x445F8A00,0x1C340"
    private let samsungFeatures = "0x7F8AD0,0x38BCB46"

    @Test("a Sonos speaker with AirPlay is audio, not a TV")
    func sonosIsAudio() {
        let d = device(manufacturer: "Sonos", services: [service("_sonos._tcp"), service("_airplay._tcp", "Sonos", ["manufacturer": "Sonos", "features": sonosFeatures])])
        #expect(d.deviceType == .audio)
        #expect(d.deviceIcon == "hifispeaker")
    }

    @Test("an AirPlay receiver with audio-only features is audio even without a speaker type")
    func featuresAlone() {
        #expect(device(services: [service("_airplay._tcp", "Amp", ["features": sonosFeatures])]).deviceType == .audio)
    }

    @Test("non-Apple AirPlay with the Samsung TV features stays a TV")
    func samsungStaysTV() {
        let d = device(manufacturer: "Samsung", services: [service("_airplay._tcp", "TV", ["manufacturer": "Samsung", "features": samsungFeatures])])
        #expect(d.deviceType == .tv)
        #expect(device(services: [service("_airplay._tcp", "TV")]).deviceType == .tv)
    }

    @Test("an Apple HomePod is audio and an Apple TV with Matter and Thread types is a TV")
    func appleRules() {
        let pod = device(manufacturer: "Apple", services: [service("_airplay._tcp", "Pod", ["model": "AudioAccessory1,1"])])
        #expect(pod.deviceType == .audio)
        let tv = device(manufacturer: "Apple", services: [service("_airplay._tcp", "TV", ["model": "AppleTV11,1"]), service("_meshcop._udp"), service("_matter._tcp")])
        #expect(tv.deviceType == .tv)
    }

    @Test("catalog types give smart home and NAS")
    func catalogKinds() {
        #expect(device(services: [service("_hue._tcp")]).deviceType == .smartHome)
        #expect(device(services: [service("_hue._tcp")]).deviceIcon == "lightbulb")
        #expect(device(services: [service("_qdiscover._tcp")]).deviceType == .nas)
        #expect(device(services: [service("_qdiscover._tcp")]).deviceIcon == "externaldrive.connected.to.line.below")
    }

    @Test("camera evidence beats the catalog and a camera type alone is a camera")
    func cameraRules() {
        #expect(device(services: [service("_http._tcp", "AMC060E7AF0A5BCE81")]).deviceType == .camera)
        #expect(device(services: [service("_axis-video._tcp")]).deviceType == .camera)
        #expect(device(services: [service("_hue._tcp"), service("_axis-video._tcp")]).deviceType == .camera)
    }

    @Test("the gateway stays a router whatever it advertises")
    func gatewayWins() {
        #expect(device(gateway: true, services: [service("_hue._tcp")]).deviceType == .router)
    }

    @Test("the Alexa type marks only roomba and irobot names")
    func alexaName() {
        #expect(device(services: [service("_amzn-alexa._tcp", "roomba-123")]).deviceType == .smartHome)
        #expect(device(services: [service("_amzn-alexa._tcp", "Echo")]).deviceType == .unknown)
    }

    @Test("a HomeKit speaker category is audio and a network category has no chip")
    func hapCategories() {
        #expect(device(services: [service("_hap._tcp", "Spk", ["ci": "26"])]).deviceType == .audio)
        #expect(device(services: [service("_hap._tcp", "Rtr", ["ci": "33"])]).deviceType == .unknown)
    }

    @Test("labels are unique and the network kind maps to no type")
    func labelsAndNetwork() {
        let labels = DeviceType.allCases.map(\.label)
        #expect(Set(labels).count == labels.count)
        #expect(DeviceType(kind: .network) == nil)
        #expect(DeviceType(kind: .nas) == .nas)
    }

    @Test("the type menu counts the types present, most first, and keeps the chosen one")
    func typeMenu() {
        let speaker = device(services: [service("_hap._tcp", "Spk", ["ci": "26"])])
        let devices = [speaker, device(services: [service("_hue._tcp")]), device(services: [service("_hue._tcp")]), device(services: [])]
        let menu = TopologyView.typeMenu(devices: devices, chosen: nil)
        #expect(menu.map(\.type) == [.smartHome, .audio] && menu.map(\.count) == [2, 1])
        let chosen = TopologyView.typeMenu(devices: devices, chosen: .nas)
        #expect(chosen.map(\.type) == [.smartHome, .audio, .nas] && chosen.map(\.count) == [2, 1, 0])
    }

    @Test("the vendor is only the device's own non-empty TXT claim, never a guess from the type name")
    func catalogVendor() {
        #expect(NetworkScanViewModel.catalogVendor(serviceType: "_elg._tcp", txtRecords: ["mf": "Corsair"]) == "Corsair")
        #expect(NetworkScanViewModel.catalogVendor(serviceType: "_elg._tcp", txtRecords: ["mf": ""]) == nil)
        #expect(NetworkScanViewModel.catalogVendor(serviceType: "_airplay._tcp", txtRecords: ["manufacturer": "Denon"]) == "Denon")
        #expect(NetworkScanViewModel.catalogVendor(serviceType: "_hue._tcp", txtRecords: [:]) == nil)
        #expect(NetworkScanViewModel.catalogVendor(serviceType: "_sonos._tcp", txtRecords: [:]) == nil)
        #expect(NetworkScanViewModel.catalogVendor(serviceType: "_http._tcp", txtRecords: [:]) == nil)
    }

    @Test("the OS guess from the OUI vendor reads the IEEE spellings, including the all caps Microsoft entry")
    func vendorOSGuess() {
        #expect(NetworkScanViewModel.inferOS(serviceType: "_http._tcp", manufacturer: "Apple, Inc.") == "Apple")
        #expect(NetworkScanViewModel.inferOS(serviceType: "_http._tcp", manufacturer: "Microsoft Corporation") == "Windows")
        #expect(NetworkScanViewModel.inferOS(serviceType: "_http._tcp", manufacturer: "MICROSOFT CORP.") == "Windows")
        #expect(NetworkScanViewModel.inferOS(serviceType: "_http._tcp", manufacturer: "Raspberry Pi Trading Ltd") == "Linux")
        #expect(NetworkScanViewModel.inferOS(serviceType: "_http._tcp", manufacturer: "Dell Inc.") == nil)
    }

    @Test("Network MIDI does not make a Mac or an iPad audio")
    func midiIsNotAudio() {
        #expect(device(services: [service("_apple-midi._udp"), service("_smb._tcp")]).deviceType == .computer)
        #expect(device(manufacturer: "Apple", services: [service("_apple-midi._udp")]).deviceType != .audio)
        #expect(device(services: [service("_apple-midi._udp")]).deviceType != .audio)
    }

    @Test("an Apple AirPort model is audio like AudioAccessory")
    func airPortIsAudio() {
        let d = device(manufacturer: "Apple", services: [service("_airplay._tcp", "AirPort", ["model": "AirPort10,115"])])
        #expect(d.deviceType == .audio)
    }

    @Test("without _airplay the _raop ft bitmap decides audio versus TV")
    func raopFeatureFallback() {
        #expect(device(services: [service("_raop._tcp", "Amp", ["ft": sonosFeatures])]).deviceType == .audio)
        #expect(device(services: [service("_raop._tcp", "TV", ["ft": samsungFeatures])]).deviceType == .tv)
        #expect(device(services: [service("_raop._tcp", "Unknown")]).deviceType == .tv)
    }

    @Test("Whisperplay alone gives no TV chip")
    func whisperplayNotTV() {
        #expect(device(services: [service("_amzn-wplay._tcp")]).deviceType == .unknown)
    }

    @Test("new HomeKit categories map to their chips")
    func moreHAPCategories() {
        #expect(device(services: [service("_hap._tcp", "Gar", ["ci": "4"])]).deviceType == .smartHome)
        #expect(device(services: [service("_hap._tcp", "Rcv", ["ci": "34"])]).deviceType == .audio)
        #expect(device(services: [service("_hap._tcp", "Stick", ["ci": "36"])]).deviceType == .tv)
    }

    @Test("an OUI-only BSH row is Smart Home with the appliance maker tag")
    func applianceMakerOnly() {
        let d = device(manufacturer: "BSH Hausgeräte GmbH", services: [])
        #expect(d.deviceType == .smartHome)
        #expect(d.isApplianceMaker)
    }

    @Test("stronger evidence beats the appliance list and unlisted vendors stay unknown")
    func applianceMakerPrecedence() {
        let mac = device(manufacturer: "Whirlpool Corporation", services: [service("_smb._tcp")])
        #expect(mac.deviceType == .computer)
        let airplay = device(manufacturer: "Electrolux", services: [service("_airplay._tcp", "TV")])
        #expect(airplay.deviceType == .tv)
        let camera = device(manufacturer: "Hikvision", services: [service("_rtsp._tcp")])
        #expect(camera.deviceType == .camera)
        #expect(!camera.isApplianceMaker)
        #expect(device(manufacturer: "Acme Widgets", services: []).deviceType == .unknown)
        #expect(!device(manufacturer: "Genie Industries, Inc.", services: []).isApplianceMaker)
        #expect(!device(manufacturer: nil, services: []).isApplianceMaker)
    }

    @Test("a payment terminal maker sets the type whatever the terminal advertises, except for the gateway")
    func paymentTerminalMaker() {
        let clover = device(manufacturer: "Clover Network, Inc.", services: [])
        #expect(clover.deviceType == .paymentTerminal)
        #expect(clover.deviceType.label == "Payment terminal" && clover.deviceIcon == "creditcard.and.123")
        #expect(device(manufacturer: "Clover Network, Inc.", services: [service("_googlecast._tcp"), service("_ipp._tcp")]).deviceType == .paymentTerminal)
        #expect(device(manufacturer: "Clover Network, Inc.", gateway: true, services: []).deviceType == .router)
        #expect(device(manufacturer: "Blue Clover Devices", services: []).deviceType == .unknown)
        #expect(OUIDatabase.shared.manufacturer(for: "d4:95:24:01:02:03") == "Clover Network, Inc.")
    }

    @Test("an appliance vendor MAC never overrides the gateway or printer evidence")
    func applianceMakerBelowGatewayAndPrinter() {
        #expect(device(manufacturer: "GE Appliances", gateway: true, services: []).deviceType == .router)
        #expect(device(manufacturer: "GE Appliances", services: [service("_ipp._tcp")]).deviceType == .printer)
    }

    @Test("new appliance and printer Bonjour types map to their chips")
    func applianceTypes() {
        #expect(device(services: [service("_mieleathome._tcp")]).deviceType == .smartHome)
        #expect(device(services: [service("_homewizard._tcp")]).deviceType == .smartHome)
        #expect(device(services: [service("_octoprint._tcp")]).deviceType == .printer)
        #expect(device(services: [service("_prusalink._tcp")]).deviceType == .printer)
    }

    @Test("the HomeKit hub type alone never makes a smart home row")
    func homekitHubIsNotSmartHome() {
        let ipad = device(manufacturer: "Apple", services: [service("_homekit._tcp"), service("_rdlink._tcp")])
        #expect(ipad.deviceType == .apple)
        let tv = device(services: [service("_homekit._tcp"), service("_mediaremotetv._tcp")])
        #expect(tv.deviceType != .smartHome)
    }

    @Test("the sideplay type is smart home only for an ecobee model")
    func sideplayGated() {
        #expect(device(services: [service("_sideplay._tcp", "t", ["mdl": "eb-STATe5-01"])]).deviceType == .smartHome)
        #expect(device(services: [service("_sideplay._tcp", "t", ["mdl": "Ecobee3"])]).deviceType == .smartHome)
        #expect(device(services: [service("_sideplay._tcp", "t", ["mdl": "Other"])]).deviceType != .smartHome)
    }

    @Test("an iPhone model or host name makes a Phone, and no type is called Other or Unknown")
    func phoneType() {
        let companion = service("_companion-link._tcp", "c", ["model": "iPhone15,2"])
        let byModel = device(manufacturer: "Apple", services: [service("_rdlink._tcp"), companion])
        #expect(byModel.deviceType == .phone)
        #expect(byModel.deviceIcon == "iphone")
        var byHost = device(manufacturer: "Apple", services: [service("_rdlink._tcp")])
        byHost.hostname = "Alexs-iPhone.local"
        #expect(byHost.deviceType == .phone)
        var android = device(services: [])
        android.hostname = "android-1a2b3c4d"
        #expect(android.deviceType == .phone)
        let macAirPlay = service("_airplay._tcp", "M", ["model": "Mac14,2"])
        var macNamedPhone = device(manufacturer: "Apple", services: [macAirPlay])
        macNamedPhone.hostname = "iphone-backup-mac.local"
        #expect(macNamedPhone.deviceType == .computer)
        #expect(DeviceType.allCases.allSatisfy { !["Other", "Unknown"].contains($0.label) })
        #expect(DeviceType(rawValue: "apple") == .apple)
        #expect(DeviceType.phone.label == "Phone")
    }

    @Test("an open Apple sync port names a silent phone, and stronger evidence still wins")
    func appleSyncPort() {
        var silent = device(services: [])
        silent.openPorts = [PortScanner.appleSyncPort]
        #expect(silent.deviceType == .phone && silent.displayInferredOS == "iOS or iPadOS (likely)")
        silent.routerName = "iPad-7.lan"
        #expect(silent.deviceType == .tablet && silent.deviceIcon == "ipad" && silent.displayInferredOS == "iPadOS (likely)")
        var tv = device(manufacturer: "Apple", services: [service("_airplay._tcp", "TV", ["model": "AppleTV11,1"])])
        tv.openPorts = [PortScanner.appleSyncPort]
        #expect(tv.deviceType == .tv)
        #expect(PortScanner.ports(cameraHint: false).contains(PortScanner.appleSyncPort) && PortScanner.silentServicePorts.contains(PortScanner.appleSyncPort))
    }

    @Test("a Samsung TV known by its UPnP name is a TV with Tizen")
    func samsungByName() {
        var tv = device(manufacturer: "Samsung Electronics Co.,Ltd", services: [])
        tv.hostname = "55\" Crystal UHD"
        #expect(tv.deviceType == .tv && tv.displayInferredOS == "Tizen (Samsung, likely)")
    }

    @Test("a maker settles the type only when nothing else does, and no evidence shows no type")
    func makerFallback() {
        #expect(device(manufacturer: "Espressif Inc.", services: []).deviceType == .smartHome)
        #expect(device(manufacturer: "Espressif Inc.", services: [service("_axis-video._tcp")]).deviceType == .camera)
        #expect(device(manufacturer: "Intel Corporate", services: []).deviceType == .computer)
        #expect(device(services: []).typeText == nil)
        #expect(DeviceType.smartHome.label == "IoT")
    }

    @Test("only a light gets a light bulb")
    func lightBulbOnlyForLights() {
        #expect(device(manufacturer: "Espressif Inc.", services: []).deviceIcon == "cpu")
        #expect(device(manufacturer: "Signify Netherlands B.V.", services: []).deviceIcon == "lightbulb")
        #expect(device(services: [service("_wled._tcp")]).deviceIcon == "lightbulb")
        #expect(device(services: [service("_ecobee._tcp")]).deviceIcon == "cpu")
    }

    @Test("a device that names its own manufacturer keeps the type of its chip")
    func chipMakerKeepsTheType() {
        var d = device(manufacturer: "RedSea", services: [])
        #expect(d.deviceType == .unknown)
        d.chipMaker = "Espressif Inc."
        #expect(d.deviceType == .smartHome && d.deviceIcon == "cpu")
        #expect(d.displayInferredOS == "ESP-IDF (Espressif, FreeRTOS-based, likely)")
    }

    @Test("a device that describes itself as a light gets the light bulb", arguments: [("reef-lights", "lightbulb"), ("reef-ato", "cpu")])
    @MainActor func describedLight(type: String, icon: String) throws {
        let xml = "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device><deviceType>\(type)</deviceType>"
            + "<manufacturer>RedSea</manufacturer></device></root>"
        let info = try #require(SSDPDeviceDescription.parse(Data(xml.utf8)))
        var d = device(manufacturer: "RedSea", services: [])
        d.chipMaker = "Espressif Inc."
        d.facts = DeviceEnrichmentCoordinator.facts(ssdp: info)
        #expect(d.deviceIcon == icon)
    }

    @Test("the description is only asked of an Espressif device with port 80 open that gave none")
    @MainActor func unannouncedDescription() {
        func url(_ mac: String?, _ ports: [Int] = [80], described: Bool = false, ip: String = "192.0.2.82") -> String? {
            DeviceEnrichmentCoordinator.unannouncedDescriptionURL(ip: ip, mac: mac, openPorts: ports, described: described)?.absoluteString
        }
        let esp = "24:0a:c4:00:00:01"
        #expect(url(esp) == "http://192.0.2.82/description.xml")
        #expect(url(esp, [443]) == nil && url(esp, described: true) == nil && url(esp, ip: "fe80::1") == nil)
        #expect(url(nil) == nil && url("00:00:5e:00:53:01") == nil)
    }
}
