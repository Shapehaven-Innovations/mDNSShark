// mDNSShark/Models/DiscoveredDevice.swift
import Foundation
import DeviceFingerprint

enum DeviceType: String, Hashable, CaseIterable {
    /// `apple` is an Apple device that shows nothing but its maker. `unknown` has no evidence at all and is never shown as a type.
    case router, phone, tablet, watch, apple, computer, printer, tv, camera, audio, smartHome, nas, paymentTerminal, unknown

    /// The chip for a catalog kind; `network` has no chip yet, so it returns nil.
    init?(kind: DeviceKind) {
        switch kind {
        case .camera:    self = .camera
        case .audio:     self = .audio
        case .tv:        self = .tv
        case .smartHome: self = .smartHome
        case .nas:       self = .nas
        case .printer:   self = .printer
        case .computer:  self = .computer
        case .network:   return nil
        }
    }

    /// The one label every surface shows (Topology menu, pin picker, Devices card).
    var label: String {
        switch self {
        case .router:   return "Router"
        case .phone:    return "Phone"
        case .tablet:   return "iPad"
        case .watch:    return "Watch"
        case .apple:    return "Apple device"
        case .computer: return "Computer"
        case .printer:  return "Printer"
        case .tv:       return "TV"
        case .camera:   return "Camera"
        case .audio:    return "Audio"
        case .smartHome: return "IoT"
        case .nas:      return "NAS"
        case .paymentTerminal: return "Payment terminal"
        case .unknown:  return "None"
        }
    }
}

/// Facts readable from a MAC address string alone, with no lookup.
enum MACAddressFacts {
    /// IEEE 802: bit 0x02 of the first octet marks a locally administered (private, randomized or derived) address, which no vendor owns.
    static func isLocallyAdministered(_ mac: String) -> Bool {
        guard let first = firstOctet(mac) else { return false }
        return first & 0x02 != 0
    }

    /// The same address with the locally administered bit cleared, in the same text format, nil when it is not set or the text is not a MAC.
    static func clearingLocalBit(_ mac: String) -> String? {
        guard let first = firstOctet(mac), first & 0x02 != 0 else { return nil }
        return String(format: "%02x", first & ~0x02) + mac.dropFirst(2)
    }

    private static func firstOctet(_ mac: String) -> UInt8? {
        guard mac.count >= 2 else { return nil }
        return UInt8(mac.prefix(2), radix: 16)
    }
}

/// How far the port probes got with a device; anything but `probed` means missing ports are unknown, not closed.
enum ProbeCoverage: Equatable { case probed, pending, refused }

struct DiscoveredDevice: Identifiable, Equatable {
    let id: UUID
    var hostname: String
    var ipAddress: String
    var macAddress: String?
    var manufacturer: String?
    var inferredOS: String?
    var openPorts: [Int]
    var bonjourServices: [BonjourService]
    var securityFindings: [SecurityFinding]
    /// True once this device's enrichment probe set has answered (or was refused), so `openPorts` is a known fact rather than pending.
    var probesSettled: Bool = false
    /// Every address seen for this device, raw as received: IPv4 first, then IPv6 (with its scope, if any).
    var addresses: [String] = []
    /// The SSDP `SERVER` headers as received (OS and product tokens), sorted, shown as their own field and never as a name.
    var ssdpServers: [String] = []
    var ssdpServer: String? {
        get { ssdpServers.first }
        set { ssdpServers = [newValue].compactMap { $0 } }
    }
    /// The `LOCATION` headers this device sent that name another address.
    var ssdpLocations: [String] {
        facts.filter { $0.source == .ssdpReply && $0.appLabel == "LOCATION" }.map(\.value).filter { URL(string: $0)?.withCanonicalHost.host.map { !([ipAddress] + addresses).contains($0) } ?? false }
    }
    /// The model the device's services name, the smallest when they differ.
    var model: String? { bonjourServices.compactMap { $0.txtRecords["md"] }.filter { !$0.isEmpty }.min() }
    /// Further host names its services gave, beside `hostname`.
    var otherNames: [String] = []
    /// The names the router's DNS gives for this address, as received, sorted; `routerName` is the first.
    var routerNames: [String] = []
    var routerName: String? {
        get { routerNames.first }
        set { routerNames = [newValue].compactMap { $0 } }
    }
    /// Seconds until the fastest answer to this scan's connection attempts.
    var replyTime: TimeInterval?
    /// What the ports that are not open did, and how fast each answered.
    var portStates = PortStates()
    /// False when every IPv4 address is outside the networks this phone or Mac is connected to (a reflected advertisement from another VLAN), nil when unknown.
    var isOnLocalSubnet: Bool?
    /// For a web port that answered with a redirect, the `Location` it sent, as received. Ports with no entry were not seen redirecting.
    var httpRedirectByPort: [Int: String] = [:]
    /// The maker of the network chip, when `manufacturer` is the one the device names itself.
    var chipMaker: String?
    /// Values the probes received, shown in the details.
    var facts: [DeviceFact] = []
    /// How many values each group lost to the limits; `facts` says it in words.
    var notKept: [DeviceFact.GroupID: Int] = [:]
    var certificatesByPort: [Int: TLSCertificateSummary] = [:]
    /// Every differing value the sources gave, strongest source first; the one shown as the main value is among them.
    var macs: [SourcedValue] = []
    var manufacturers: [SourcedValue] = []
    var systems: [SourcedValue] = []
    /// True when probing was refused for this host's addresses (none of them is private), so its open ports are unknown.
    var probeRefused: Bool = false
    /// Ports the subnet sweep's connection check found open, and those it found refused with a TCP reset.
    var sweepOpenPorts: Set<Int> = []
    var sweepRefusedPorts: Set<Int> = []
    /// True when any scan row behind this device came from an SSDP reply.
    var heardSSDP = false
    /// True when the device was listed because it answered ARP.
    var answeredARP = false
    /// True when the sweep listed this address as the gateway although it did not answer.
    var isAssumedGateway = false
    /// "iPhone" or "iPad" on the row of the phone this app runs on, as the system reports it; nil on every other row.
    var ownModel: String?
    /// The user's saved name, icon and notes for this row, applied by the scan view model; `hostname` stays the raw network name.
    var saved: LANSaved?

    init(id: UUID = UUID(), hostname: String, ipAddress: String,
         macAddress: String? = nil, manufacturer: String? = nil,
         inferredOS: String? = nil, openPorts: [Int] = [],
         bonjourServices: [BonjourService] = [], securityFindings: [SecurityFinding] = [],
         probesSettled: Bool = false, addresses: [String] = []) {
        self.id = id; self.hostname = hostname; self.ipAddress = ipAddress
        self.macAddress = macAddress; self.manufacturer = manufacturer
        self.inferredOS = inferredOS; self.openPorts = openPorts
        self.bonjourServices = bonjourServices; self.securityFindings = securityFindings
        self.probesSettled = probesSettled; self.addresses = addresses
    }

    // Compares the late-enriched fields too, so SwiftUI redraws a row when enrichment lands; securityFindings is left out.
    static func == (l: DiscoveredDevice, r: DiscoveredDevice) -> Bool {
        l.id == r.id && l.hostname == r.hostname && l.ipAddress == r.ipAddress
            && l.macAddress == r.macAddress && l.manufacturer == r.manufacturer
            && l.inferredOS == r.inferredOS && l.openPorts == r.openPorts
            && l.bonjourServices == r.bonjourServices
            && l.probesSettled == r.probesSettled && l.addresses == r.addresses && l.ssdpServers == r.ssdpServers
            && l.isOnLocalSubnet == r.isOnLocalSubnet && l.isDefaultGateway == r.isDefaultGateway && l.httpRedirectByPort == r.httpRedirectByPort
            && l.facts == r.facts && l.notKept == r.notKept && l.certificatesByPort == r.certificatesByPort
            && l.probeRefused == r.probeRefused
            && l.sweepOpenPorts == r.sweepOpenPorts && l.sweepRefusedPorts == r.sweepRefusedPorts
            && l.heardSSDP == r.heardSSDP && l.answeredARP == r.answeredARP && l.isAssumedGateway == r.isAssumedGateway && l.saved == r.saved
            && l.ownModel == r.ownModel && l.routerNames == r.routerNames && l.otherNames == r.otherNames && l.replyTime == r.replyTime && l.portStates == r.portStates
            && l.chipMaker == r.chipMaker && l.macs == r.macs && l.manufacturers == r.manufacturers && l.systems == r.systems
    }

    /// What another source gave for a value that Device Info already shows, ignoring case and MAC separators.
    var otherMACs: [SourcedValue] {
        func key(_ mac: String) -> String { mac.lowercased().filter(\.isHexDigit) }
        return macs.filter { key($0.value) != macAddress.map(key) }
    }
    var otherManufacturers: [SourcedValue] { Self.differing(manufacturers, from: [manufacturer, chipMaker]) }
    /// The shown system can refine the merged one, as "Debian 13" does "Linux (likely)", so neither is listed again.
    var otherSystems: [SourcedValue] { Self.differing(systems, from: [inferredOS, displayInferredOS]) }

    private static func differing(_ values: [SourcedValue], from shown: [String?]) -> [SourcedValue] {
        let shown = Set(shown.compactMap { $0?.lowercased() })
        return values.filter { !shown.contains($0.value.lowercased()) }
    }

    /// "4 ms", or "Under 1 ms".
    var replyTimeText: String? { replyTime.map(Self.timeText) }

    static func timeText(_ seconds: TimeInterval) -> String {
        seconds < 0.001 ? "Under 1 ms" : "\(Int((seconds * 1_000).rounded())) ms"
    }

    /// The saved name (with "(by address)" for an address-only entry) or the raw name.
    var shownName: String { saved?.displayName ?? hostname }
    /// "Espressif device" for a device known only by its address and its maker.
    var makerName: String? {
        guard shownName == ipAddress, shownType == .unknown || shownType == .smartHome && (chipMaker ?? manufacturer).map(MakerTypeHint.isIoTMaker) == true else { return nil }
        return manufacturer.flatMap(BLEDisplayName.shortCompany).map { "\($0) device" }
    }
    /// The type as text, nil when nothing names one: the row then shows no type.
    var typeText: String? { shownType == .unknown ? nil : shownType.label }
    /// The name the map and the lists show.
    var listName: String { makerName ?? shownName }
    /// The type the user chose, else the detected one. Probing, camera hints, the gateway rule and deep links keep using `deviceType`.
    var shownType: DeviceType { saved?.typeOverride.flatMap(DeviceType.init(rawValue:)) ?? deviceType }
    /// The saved icon, else the shown type's icon (the detected icon, with its Apple model glyph, when the type is not overridden).
    var shownIcon: String { saved?.icon ?? (shownType == deviceType ? deviceIcon : shownType.symbol) }
    /// True when the user marked this device Unrecognized.
    var isMarkedUnrecognized: Bool { saved?.isUnrecognized == true }

    var probeCoverage: ProbeCoverage {
        if probeRefused { return .refused }
        return probesSettled ? .probed : .pending
    }

    /// Whether the system's default gateway is one of this device's addresses; nil when the gateway is unknown.
    var isDefaultGateway: Bool?

    /// The system's answer when there is one, otherwise the guess that the router is at x.x.x.1.
    var isGateway: Bool { isDefaultGateway ?? ipAddress.hasSuffix(".1") }

    /// Literal lines about where this device sits and how it was learned. The remote network's prefix length is unknowable, so none is claimed.
    func networkNote(ownCIDRs: [String]) -> [String] {
        var lines: [String] = []
        let phone = ownCIDRs.joined(separator: ", ")
        switch isOnLocalSubnet {
        case true:  lines.append("Same network as this phone (\(phone))")
        case false: lines.append("Outside this phone's network (device \(ipAddress), outside: \(phone))")
        case nil:   lines.append("Network not known")
        }
        let types = bonjourServices.map(\.serviceType)
        let viaBonjour = !types.isEmpty
        if viaBonjour { lines.append("Bonjour advertisement (\(Array(Set(types)).sorted().joined(separator: ", ")))") }
        if heardSSDP { lines.append("SSDP reply") }
        if isOnLocalSubnet == false, viaBonjour, !heardSSDP {
            lines.append("Your router may be repeating this advertisement from another network (not confirmed).")
        }
        if probeRefused { lines.append("Skipped: not a private address") } else if isOnLocalSubnet == false {
            lines.append(probesSettled ? "Probes finished" : "Probes pending")
        }
        return lines
    }

    static let ownMACUnreadable = "Not readable by iOS"
    static let ownMACPointer = "iOS does not let apps read this phone's own address. Settings, Wi-Fi, (i) shows the one this network sees. Tap Edit to add it here."

    /// True when one of this phone's own addresses is on the row.
    func isOwnPhone(ownKeys: Set<String>) -> Bool {
        !ownKeys.isDisjoint(with: ([ipAddress] + addresses).map(LocalInterfaces.addressMatchKey))
    }

    /// The MAC as shown: the literal value, the one the user entered for this phone, or why this phone's own is missing.
    func macDisplay(isOwnPhone: Bool) -> String {
        if let macAddress { return macAddress }
        guard isOwnPhone else { return "Unknown" }
        return saved?.enteredMAC.map { "\($0) (entered by you)" } ?? Self.ownMACUnreadable
    }

    /// Why a checked device on this network shows no MAC; `macsListed` says that iOS did list another device's MAC in this scan.
    func missingMACNote(isOwnPhone: Bool, macsListed: Bool) -> String? {
        guard macAddress == nil, !isOwnPhone, macsListed, isOnLocalSubnet == true, probeCoverage == .probed else { return nil }
        return "iOS had no MAC address for this device when it was checked. Scanning again while it is awake may show it."
    }

    /// Why the header shows an unusual address or no name. `ownCIDRs` are this phone's own networks.
    func addressNotes(isOwnPhone: Bool, ownCIDRs: [String]) -> [String] {
        guard !isOwnPhone else { return [] }
        var notes: [String] = []
        if ipAddress.hasPrefix("169.254.") {
            let direct = ownCIDRs.contains { $0.hasPrefix("169.254.") }
            notes.append(direct
                ? "Self-assigned address, not from the router. This iPhone has a direct link, such as a USB cable, so this device may also be listed at its Wi-Fi address."
                : "Self-assigned address. The device may not have received an address from the router.")
        }
        if hostname == ipAddress, saved?.name == nil { notes.append("No device name was found, so the address is shown.") }
        return notes
    }

    /// True when the MAC is private or derived, so the vendor cannot be read from it.
    var hasLocallyAdministeredMAC: Bool { macAddress.map(MACAddressFacts.isLocallyAdministered) ?? false }

    /// A plain-text note about a locally administered MAC, nil otherwise. When the address with that bit cleared belongs to a known vendor
    /// (a guest network's address is often derived from the device's own that way) it says so and marks that as inferred.
    func macNote(vendorLookup: (String) -> String?) -> String? {
        guard let mac = macAddress, MACAddressFacts.isLocallyAdministered(mac) else { return nil }
        var note = "Private or locally administered MAC address, so the vendor cannot be read from it."
        if let cleared = MACAddressFacts.clearingLocalBit(mac), let vendor = vendorLookup(cleared) {
            note += " With that bit cleared the address is \(cleared), which belongs to \(vendor). This is inferred, not confirmed."
        }
        return note
    }

    /// The system the views show: this phone's own, then what the recognition table reads as stated, then the older rules,
    /// where a likely answer of the table improves on a mere family.
    var displayInferredOS: String? { shownSystem.name }

    /// Where the shown system came from, nil when an older rule answered.
    var systemReason: String? { shownSystem.reason }

    /// Both at once, for a view that shows both.
    var shownSystem: (name: String?, reason: String?) {
        let older = ruleFileOS
        guard ownModel == nil, let answer = recognition.system, !keeps(older, over: answer) else { return (older, nil) }
        return (answer.value, answer.reason)
    }

    /// Whether the older rules' answer says more than the table's.
    private func keeps(_ older: String?, over answer: Recognition.Answer) -> Bool {
        // A product that named itself in its own protocol, such as "UniFi (UDM)", is more than the distribution under it.
        if let inferredOS, !hasOnlyFamilyOS { return answer.certainty == .likely || !inferredOS.hasSuffix("likely)") }
        guard let older else { return false }
        // Only a system that named itself has no "likely", so it is a product or a version, and either says more than a distribution.
        if answer.isDistribution { return !(older.hasSuffix("likely)") || Self.isFamily(older)) }
        guard answer.certainty == .likely else { return false }
        return older.hasPrefix(answer.value.replacingOccurrences(of: " (likely)", with: "")) || !(older.hasSuffix("likely)") || Self.isFamily(older))
    }

    /// Everything this device sent, in the form the recognition rules read.
    var recognitionEvidence: RecognitionEvidence {
        var evidence = RecognitionEvidence()
        for service in bonjourServices { evidence.addService(type: service.serviceType, name: service.serviceName, txt: service.txtRecords) }
        for server in ssdpServers { evidence.add(.serverHeader, server) }
        for fact in facts {
            switch fact.appLabel {
            case "Server": evidence.add(.serverHeader, fact.value)
            case "ST" where fact.source == .ssdpReply, "USN" where fact.source == .ssdpReply: evidence.add(.searchTarget, fact.value)
            case "Title": evidence.add(.title, fact.value)
            case "Realm": evidence.add(.realm, fact.value)
            case "Banner" where fact.value.hasPrefix("SSH-"): evidence.add(.sshBanner, fact.value)
            case "Set-Cookie": evidence.add(.cookieName, HTTPBannerParser.cookieName(fact.value))
            case "X-Powered-By": evidence.add(.poweredBy, fact.value)
            case "WWW-Authenticate": for realm in HTTPBannerParser.realms(fact.value) { evidence.add(.realm, realm) }
            case "Generator": evidence.add(.generator, fact.value)
            case "Heading": evidence.add(.heading, fact.value)
            case DeviceFact.computerName: evidence.add(.hostName, fact.value)
            case "Device type": evidence.add(.upnpType, fact.value)
            case "Name", "Model", "Model number": evidence.add(.productName, fact.value)
            default: break
            }
        }
        for (_, certificate) in certificatesByPort.sorted(by: { $0.key < $1.key }) {
            evidence.add(.certificateSubject, certificate.subjectCN)
            for name in certificate.subject("Organization") + certificate.subject("Unit") { evidence.add(.certificateOrganization, name) }
            for field in ([certificate] + certificate.chain).flatMap(\.issuer) where ["Common name", "Organization"].contains(field.label) { evidence.add(.certificateIssuer, field.value) }
        }
        // A device without a name carries its address there.
        if hostname != ipAddress { evidence.add(.hostName, hostname) }
        for name in otherNames + routerNames { evidence.add(.hostName, name) }
        evidence.add(.productName, model)
        evidence.add(.manufacturer, manufacturer)
        evidence.add(.manufacturer, chipMaker)
        for port in Set(openPorts).union(sweepOpenPorts).sorted() { evidence.add(.openPort, String(port)) }
        return evidence
    }

    var recognition: Recognition { RecognitionEngine.recognize(recognitionEvidence) }

    /// `inferredOS` if any real source (banner text, ground-truth
    /// discovery reply, etc) ever supplied one; otherwise a generic
    /// manufacturer-based guess computed fresh here, never persisted.
    /// Deliberately NOT folded into `inferredOS`/`merge()`'s stored state:
    /// writing a guess into that field would permanently block a later,
    /// more specific non-ground-truth OS answer from a slower probe batch
    /// from ever landing, since the field would no longer look empty. See
    /// `DeviceEnrichment.merge()`'s doc comment for the full reasoning.
    private var ruleFileOS: String? {
        // This phone's own system version is a fact.
        if ownModel != nil { return inferredOS }
        if hasOnlyFamilyOS, let os = OSInference.os(for: osEvidence) { return os }
        if hasOnlyFamilyOS, hasAppleSyncPort { return "iOS or iPadOS (likely)" }
        // "Apple" alone names the maker; an Apple phone narrows it to iOS, whose version the network does not show.
        if shownType == .phone, manufacturer?.contains("Apple") == true, inferredOS == nil || inferredOS == "Apple" { return "iOS (likely)" }
        return inferredOS ?? (chipMaker ?? manufacturer).flatMap { inferredOSFamily(forManufacturer: $0) }
    }

    /// True when a probe or the maker gave only a family, which anything the device says about itself improves on.
    private var hasOnlyFamilyOS: Bool { inferredOS.map(Self.isFamily) ?? true }

    private static func isFamily(_ os: String) -> Bool {
        ["Apple", "Linux", "Windows", "Windows (likely)", "Cisco/Solaris (likely)"].contains(os) || os.hasPrefix("Linux")
    }

    private var osEvidence: OSEvidence {
        OSEvidence(manufacturer: manufacturer,
                   services: bonjourServices.map { .init(type: $0.serviceType, name: $0.serviceName, txt: $0.txtRecords) },
                   serverHeaders: ssdpServers + facts.filter { $0.appLabel == "Server" }.map(\.value),
                   productNames: facts.filter { $0.appLabel == "Name" }.map(\.value), hostNames: [hostname, routerName].compactMap { $0 })
    }

    /// The port iPhones and iPads keep open for syncing with a computer; nothing else listens there.
    private var hasAppleSyncPort: Bool { openPorts.contains(PortScanner.appleSyncPort) }

    /// Read from the host name, then the router's name, then the name the device gives its Continuity service.
    private var nameHint: HostNameHint? {
        let own = bonjourServices.filter { $0.serviceType.hasPrefix("_companion-link._tcp") }.map(\.serviceName).sorted()
        return ([hostname, routerName].compactMap { $0 } + own).lazy.compactMap { HostNameHint($0) }.first
    }

    private var namesATV: Bool {
        ([hostname] + facts.filter { ["Name", "Model"].contains($0.appLabel) }.map(\.value)).contains(where: TVHint.isTV)
    }

    /// Every model string the services advertise, so the type is a function of all the evidence and not of which service arrived first.
    private var advertisedModels: [String] {
        bonjourServices.compactMap { $0.txtRecords["model"] ?? $0.txtRecords["am"] } + [ownModel].compactMap { $0 }
    }

    /// Fills this phone's own row with what the system says about it, which outranks anything a probe guessed.
    mutating func applyOwnPhoneFacts(model: String, os: String) {
        ownModel = model
        manufacturer = "Apple"
        inferredOS = os
    }

    /// Any one camera signal counts: a camera-only vendor, a camera service type or instance name, a HomeKit camera category, or a Matter camera device type.
    private var hasCameraEvidence: Bool {
        if let manufacturer, CameraHint.isCameraVendor(manufacturer) { return true }
        return bonjourServices.contains { service in
            CameraHint.isCameraServiceType(service.serviceType)
                || CameraHint.isCameraInstanceName(service.serviceName)
                || (service.serviceType == "_hap._tcp" && service.txtRecords["ci"].map(CameraHint.isCameraHAPCategory) == true)
                || (service.serviceType == "_matterc._udp" && service.txtRecords["DT"].map(CameraHint.isCameraMatterDeviceType) == true)
        }
    }

    /// Types that mark a speaker, so a non-Apple AirPlay receiver carrying one is audio and not a TV.
    private static let speakerTypes: Set<String> = [
        "_sonos._tcp", "_heos-audio._tcp", "_soundtouch._tcp", "_bangolufsen._tcp",
        "_musc._tcp", "_linkplay._tcp", "_netaudio-arc._udp", "_netaudio-cmc._udp",
    ]

    /// The first catalog kind over the services, ordered by type then name so the answer does not depend on arrival order.
    private var catalogKind: DeviceKind? {
        let ordered = bonjourServices.sorted { ($0.serviceType, $0.serviceName) < ($1.serviceType, $1.serviceName) }
        for service in ordered {
            if let kind = BonjourTypeCatalog.kind(serviceType: service.serviceType, instanceName: service.serviceName, txt: service.txtRecords),
               DeviceType(kind: kind) != nil { return kind }
        }
        return nil
    }

    var deviceType: DeviceType {
        let detected = detectedType
        guard detected == .apple || detected == .unknown else { return detected }
        let byModel: [(prefix: String, type: DeviceType)] = [("iPhone", .phone), ("iPad", .tablet), ("Watch", .watch), ("AppleTV", .tv)]
        if let known = byModel.first(where: { entry in advertisedModels.contains { $0.hasPrefix(entry.prefix) } }) { return known.type }
        // A host name the owner or the phone itself set; only consulted when nothing stronger named the type.
        switch nameHint?.device {
        case .phone: return .phone
        case .computer: return .computer
        case .tv: return .tv
        case .speaker: return .audio
        case .tablet: return nameHint?.isApple == true ? .tablet : .phone
        case .watch: return .watch
        case nil: break
        }
        if detected == .unknown, namesATV || facts.contains(where: { $0.source == .samsungTV }) { return .tv }
        // An iPhone or iPad that does not say which; phones are the common case.
        if hasAppleSyncPort { return .phone }
        guard detected == .unknown, let manufacturer else { return detected }
        if MakerTypeHint.isPCAdapterMaker(manufacturer) { return .computer }
        return MakerTypeHint.isIoTMaker(chipMaker ?? manufacturer) ? .smartHome : .unknown
    }

    private var detectedType: DeviceType {
        if isGateway { return .router }
        if manufacturer.map(PaymentTerminalHint.isPaymentTerminalVendor) == true { return .paymentTerminal }
        let types = bonjourServices.map { $0.serviceType }
        let models = advertisedModels
        if types.contains("_airplay._tcp") || types.contains("_raop._tcp") {
            var airplayTXT = bonjourServices.first { $0.serviceType == "_airplay._tcp" }?.txtRecords ?? [:]
            // A RAOP-only receiver carries the same feature bitmap under `ft`.
            if airplayTXT["features"] == nil, let ft = bonjourServices.first(where: { $0.serviceType == "_raop._tcp" })?.txtRecords["ft"] { airplayTXT["features"] = ft }
            guard manufacturer?.contains("Apple") == true else {
                if types.contains(where: Self.speakerTypes.contains) || BonjourTypeCatalog.isAudioOnlyAirPlay(txt: airplayTXT) { return .audio }
                return .tv
            }
            if models.contains(where: { $0.hasPrefix("AudioAccessory") || $0.hasPrefix("AirPort") }) { return .audio }
            if models.contains(where: { $0.hasPrefix("Mac") || $0.hasPrefix("iMac") }) { return .computer }
            // An AirPlay row with no usable model must not hide a file-sharing service that marks a Mac.
            if models.isEmpty, types.contains("_smb._tcp") || types.contains("_afpovertcp._tcp") { return .computer }
            return .apple
        }
        if hasCameraEvidence { return .camera }
        // Amazon's TVs and sticks also advertise Matter, which alone reads as smart home.
        if bonjourServices.contains(where: { $0.serviceType.hasPrefix("_amzn-wplay._tcp") && $0.txtRecords["n"]?.contains("Fire TV") == true }) { return .tv }
        if let kind = catalogKind, let type = DeviceType(kind: kind) { return type }
        if types.contains("_ipp._tcp") || types.contains("_printer._tcp") { return .printer }
        // _rdlink._tcp is advertised only by iPhone and iPad, so it marks an Apple device without saying which.
        if types.contains("_apple-mobdev2._tcp") || types.contains("_airdrop._tcp") || types.contains("_rdlink._tcp") { return .apple }
        if types.contains("_afpovertcp._tcp") || types.contains("_smb._tcp") { return .computer }
        if manufacturer?.contains("Apple") == true { return .apple }
        if isApplianceMaker { return .smartHome }
        return .unknown
    }

    /// True only when the MAC vendor is exactly on the appliance list; a vendor fact, not proof of the device type.
    var isApplianceMaker: Bool { manufacturer.map(ApplianceVendorHint.isApplianceVendor) ?? false }

    var deviceIcon: String { deviceType == .smartHome && isLight ? "lightbulb" : deviceType.symbol }

    private static let lightTypes = ["_hue._tcp", "_lifx._udp", "_nanoleafapi._tcp", "_wled._tcp", "_elg._tcp"]

    /// Only a light's own service, maker or description counts; most smart home devices are something else.
    private var isLight: Bool {
        bonjourServices.contains { service in Self.lightTypes.contains { service.serviceType.hasPrefix($0) } } || manufacturer.map(MakerTypeHint.isLightMaker) == true
            || facts.contains { $0.source == .ssdpDescription && $0.appLabel == "Device type" && $0.value.lowercased().contains("light") }
    }
}

extension DeviceType {
    /// The SF Symbol for this type.
    var symbol: String {
        switch self {
        case .router:   return "wifi.router"
        case .tv:       return "tv"
        case .camera:   return "video"
        case .audio:    return "hifispeaker"
        case .smartHome: return "cpu"
        case .nas:      return "externaldrive.connected.to.line.below"
        case .paymentTerminal: return "creditcard.and.123"
        case .printer:  return "printer"
        case .phone:    return "iphone"
        case .tablet:   return "ipad"
        case .watch:    return "applewatch"
        case .apple:    return "laptopcomputer.and.iphone"
        case .computer: return "laptopcomputer"
        case .unknown:  return "network"
        }
    }
}
