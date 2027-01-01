// mDNSShark/Security/SecurityViewModel.swift
import Foundation
import DeviceFingerprint
import Combine
import os

/// User-facing reason a threat-data refresh didn't succeed. Distinct from
/// `ThreatRefreshError` (the actor's internal error) so the UI only has to
/// handle the handful of cases it actually shows different copy for.
enum ThreatRefreshFailure: Equatable {
    case captureActive
    case cancelledByCapture
    case network
    case unusableData
    case saveFailed
}

/// A port that shows another certificate than before.
struct CertificateChange: Equatable {
    let port: Int
    /// Whether the name or issuer changed too, nil when the earlier ones are not known.
    let identityChanged: Bool?
}

@MainActor
final class SecurityViewModel: ObservableObject {
    @Published var findings:     [SecurityFinding] = []
    @Published private(set) var isRefreshing: Bool = false
    @Published private(set) var threatDataStatus: ThreatDataStatus?
    @Published private(set) var refreshError: ThreatRefreshFailure?
    /// When the last refresh finished both its KEV and NVD phases.
    @Published private(set) var lastRefreshCompletedAt: Date?
    /// Set while this device's iOS is missing the CVE-2026-114015 fix; the Security card shows it.
    @Published private(set) var osAdvisory: OSAdvisoryRule.Advisory?

    /// How many of the assessed devices were probed, nil before there are any.
    @Published private(set) var coverage: ScanCoverage?
    /// When the scan behind the assessed devices began.
    private(set) var scannedAt: Date?

    private let threatDatabase: ThreatDatabase
    private let isTunnelActive: @Sendable () async -> Bool
    private let currentOSAdvisory: OSAdvisoryRule.Advisory?
    private let defaults: UserDefaults
    private var accepted: AcceptedFindings
    /// Answers to the login method check, by device. A new scan drops them.
    private var loginMethods: [UUID: SSHLoginMethods.Outcome] = [:]
    @Published private(set) var checkingLogin: Set<UUID> = []
    private var firstSeen: AcceptedFindings
    private var refreshTask: Task<Void, Never>?
    /// Row id to the certificates that changed since the scan before.
    var certificateChanges: [UUID: [CertificateChange]] = [:] {
        didSet { if certificateChanges != oldValue { assess(devices: lastAssessedDevices) } }
    }
    /// The Wi-Fi network the phone is on, nil when iOS does not share it.
    var wifi: WiFiNetwork? {
        didSet { if wifi != oldValue { assess(devices: lastAssessedDevices) } }
    }
    private var lastAssessedDevices: [DiscoveredDevice] = []
    /// Threat data copied off the actor; nil until the first load, so vendor lookups run synchronously once set.
    private var snapshot: ThreatSnapshot?
    private let logger = Logger(subsystem: "com.mDNSShark", category: "SecurityViewModel")

    // MARK: - Rules

    // 1900 is UDP and not in the scanner's probe list (`PortScanner.ports`), so that rule cannot fire today.
    private let portRules: [Int: (Severity, String, String, String)] = [
        // Only cleartext-credential ports are critical; nothing here checks versions, so every other rule caps at .warning.
        23:   (.critical,     "Telnet Exposed",            "Exposed Telnet service. Telnet sends logins and passwords in cleartext.",                    "Disable Telnet. Use SSH instead."),
        21: (.critical, "FTP Exposed", "Exposed FTP service. FTP sends logins and passwords in cleartext unless it is set up to use TLS.", "Disable FTP. Use SFTP/SCP instead."),
        5900: (.warning,      "VNC Exposed",               "Exposed VNC remote desktop service on the local network.",                                   "Disable VNC or restrict to trusted IPs."),
        5800: (.warning,      "VNC Web Interface Exposed", "Exposed VNC web console on the local network.",                                              "Disable VNC web interface."),
        3389: (.warning,      "RDP Exposed",               "Exposed Remote Desktop service. RDP is a common brute-force target.",                        "Disable RDP or restrict to VPN only."),
        445:  (.warning,      "SMB Exposed",               "Exposed SMB file sharing service on the local network.",                                     "Keep SMB patched. Disable if unused."),
        139:  (.warning,      "NetBIOS Exposed",           "NetBIOS session service exposed.",                                                           "Disable NetBIOS over TCP/IP if unused."),
        22: (.warning, "SSH Exposed", "SSH gives remote shell access to this device.", "Use key-based SSH auth. Disable root login."),
        554: (.warning, "RTSP Stream Exposed", SecurityViewModel.rtspOpenText, "Set a strong camera password. Turn off RTSP if you do not use it."),
        1900: (.informational,"UPnP Exposed",              "UPnP can be abused to open router ports without authorization.",                             "Disable UPnP on your router if unused."),
        80:   (.informational,"HTTP Service",              "Unencrypted HTTP service. Traffic is readable on the local network.",                        "Prefer HTTPS."),
        8080: (.informational,"HTTP Alternate Port",       "HTTP service on port 8080.",                                                                 "Confirm this is an intended service."),
        443: (.informational, "HTTPS Admin Interface", "An encrypted admin or login page answers on port 443.", "Confirm this is an intended service and uses a strong password."),
        8443: (.informational,"HTTPS Alternate Port",      "HTTPS service on port 8443.",                                                                 "Confirm this is an intended service.")
    ]

    static let rtspOpenText = "Anyone on this network may be able to watch this camera or stream."
    static let httpLoginTitle = "Cleartext HTTP Login"
    /// The title's earlier wording, still used in the stored key so what the user accepted stays accepted.
    private static let httpLoginKeyTitle = "Admin Page over HTTP"
    /// Shares its stored key with the admin interface, so a changed page does not undo an acceptance.
    static let httpsServiceTitle = "HTTPS Service"
    static let legacySSHTitle = "Legacy SSH Algorithms"

    // All informational: an advertisement says a service may be running, not that its port is open.
    private let bonjourRules: [String: (Severity, String, String, String)] = [
        "_telnet._tcp":           (.informational,"Telnet Advertised via Bonjour",  "A Telnet service is advertised. Telnet sends logins and passwords in cleartext.",   "Disable Telnet if unused. Use SSH instead."),
        "_rfb._tcp":              (.informational,"VNC Advertised via Bonjour",     "A VNC remote desktop service is advertised.",                                        "Disable VNC or restrict to trusted hosts."),
        "_vnc._tcp":              (.informational,"VNC Advertised via Bonjour",     "A VNC remote desktop service is advertised.",                                        "Disable VNC or restrict to trusted hosts."),
        "_ftp._tcp":              (.informational,"FTP Advertised via Bonjour",     "An FTP service is advertised. FTP sends logins and passwords in cleartext.",         "Disable FTP if unused. Use SFTP instead."),
        "_remotemanagement._tcp": (.informational,"Remote Management Advertised",   "Apple Remote Desktop management is advertised on the network.",                      "Restrict Remote Management to authorized users."),
        "_ssh._tcp":              (.informational,"SSH Advertised via Bonjour",     "An SSH remote access service is advertised.",                                        "Use key-based auth. Disable root login."),
        "_smb._tcp":              (.informational,"SMB File Sharing Advertised",    "A Windows-compatible file sharing service is advertised.",                           "Keep SMB patched. Restrict shares."),
        "_workstation._tcp":      (.informational,"SMB Workstation Advertised",     "A workstation SMB service is advertised.",                                           "Ensure SMB shares require authentication."),
        "_http._tcp":             (.informational,"HTTP Service Advertised",        "A web service is advertised over Bonjour; whether it is encrypted is not known.",                                                  "Prefer HTTPS."),
        "_airplay._tcp":          (.informational,"AirPlay Receiver Advertised",    "This device accepts AirPlay streams from other devices on the network.",             "Limit AirPlay to the current user or turn it off when unused."),
        "_raop._tcp":             (.informational,"AirPlay Receiver Advertised",    "This device accepts AirPlay streams from other devices on the network.",             "Limit AirPlay to the current user or turn it off when unused."),
        "_hap._tcp":              (.informational,"HomeKit Accessory Present",      "A HomeKit device is on your network.",                                               "Ensure HomeKit uses a secure home hub."),
        "_printer._tcp":          (.informational,"Network Printer Discovered",     "A network printer is available.",                                                    "Keep printer firmware up to date."),
        "_ipp._tcp":              (.informational,"IPP Printer Discovered",         "An IPP-capable printer is discoverable.",                                            "Keep printer firmware up to date.")
    ]

    // MARK: - Init

    init(threatDatabase: ThreatDatabase, isTunnelActive: @escaping @Sendable () async -> Bool,
         osVersion: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion,
         isPad: Bool = DeviceModel.isPad, machine: String = DeviceModel.machine,
         defaults: UserDefaults = .standard) {
        self.defaults = defaults
        accepted = AcceptedFindings(defaults: defaults)
        firstSeen = AcceptedFindings(defaults: defaults, storageKey: AcceptedFindings.firstSeenKey)
        self.threatDatabase = threatDatabase
        self.isTunnelActive = isTunnelActive
        // The version and model cannot change while the app runs, so the rule is evaluated once.
        currentOSAdvisory = OSAdvisoryRule.advisory(osVersion, isPad: isPad, machine: machine)
    }

    // MARK: - Public API

    /// Pure derivation of findings from the device rows and the current threat snapshot; safe to call from a `@Published` willSet sink.
    /// `scannedAt` is when their scan began; without it the last one stands.
    func assess(devices: [DiscoveredDevice], scannedAt: Date? = nil) {
        lastAssessedDevices = devices
        if let scannedAt {
            if scannedAt != self.scannedAt { loginMethods = [:] }
            self.scannedAt = scannedAt
        }
        let covered = ScanCoverage(devices: devices)
        if coverage != covered { coverage = covered }
        var all: [SecurityFinding] = []
        for device in devices {
            all += certificateFindings(device: device) + portFindings(device: device) + bonjourFindings(device: device) + threatFindings(device: device)
        }
        if let router = devices.first(where: { $0.isDefaultGateway == true }) { all += wifiFindings(router: router) }
        if let currentOSAdvisory { all.append(currentOSAdvisory.finding) }
        if osAdvisory != currentOSAdvisory { osAdvisory = currentOSAdvisory }
        let vendors = Dictionary(devices.map { ($0.id, $0.manufacturer) }, uniquingKeysWith: { first, _ in first })
        for index in all.indices {
            all[index].acceptedAt = accepted.date(all[index].acceptKey)
            all[index].vendor = vendors[all[index].deviceID] ?? nil
        }
        markFirstSeen(&all, devices: devices)
        for index in all.indices where all[index].isSSH {
            guard let outcome = loginMethods[all[index].deviceID] else { continue }
            all[index].loginMethods = outcome.text
            all[index].knowsLoginMethods = outcome.isAnswer
        }
        var seen = Set<String>()
        let deduped = all.filter { f in seen.insert(findingKey(f)).inserted }
        // Reuse existing IDs so unchanged rows keep their identity, and skip publishing an identical result.
        let existingIDs = Dictionary(findings.map { (findingKey($0), $0.id) }, uniquingKeysWith: { first, _ in first })
        let updated = deduped.map { f in existingIDs[findingKey(f)].map { f.withID($0) } ?? f }
        if updated != findings { findings = updated }
    }

    /// Dates every keyed finding. One is new only when both its device and the record of findings are older than the latest scan.
    private func markFirstSeen(_ all: inout [SecurityFinding], devices: [DiscoveredDevice]) {
        guard let scannedAt else { return }
        firstSeen.addMissing(all.compactMap(\.acceptKey), date: max(Date(), scannedAt), in: defaults)
        let known = Set(devices.filter { $0.saved.map { $0.firstSeen < scannedAt } ?? false }.map(\.id))
        let hasHistory = firstSeen.dates.values.min().map { $0 < scannedAt } ?? false
        for index in all.indices {
            guard let date = firstSeen.date(all[index].acceptKey) else { continue }
            all[index].firstSeen = date
            all[index].isNew = hasHistory && date >= scannedAt && known.contains(all[index].deviceID)
        }
    }

    /// The name findings show: the saved name when there is one, else the raw one. Finding identity never reads it.
    /// A device with no name is just its address, not the address twice.
    static func findingName(_ device: DiscoveredDevice) -> String {
        device.shownName == device.ipAddress ? device.ipAddress : "\(device.shownName) · \(device.ipAddress)"
    }

    /// The raw network name, only when a saved name replaces it in `findingName`.
    static func rawName(_ device: DiscoveredDevice) -> String? {
        device.saved?.name == nil || device.hostname == device.ipAddress ? nil : device.hostname
    }

    /// Asks the device's SSH server which login methods it accepts. Only a tap starts it.
    /// Returns what the server said, nil when nothing of it counts.
    @discardableResult
    func checkLoginMethods(of device: DiscoveredDevice,
                           run: (String) async -> SSHLoginCheck.Answer = { await SSHLoginCheck.run(ip: $0) }) async -> SSHLoginMethods.Received? {
        guard checkingLogin.insert(device.id).inserted else { return nil }
        let scan = scannedAt, (outcome, received) = await run(device.ipAddress)
        checkingLogin.remove(device.id)
        // A scan that began meanwhile may have given the address to another device.
        guard scan == scannedAt else { return nil }
        loginMethods[device.id] = outcome
        assess(devices: lastAssessedDevices)
        return received
    }

    /// Moves a finding to Accepted, or back with nil. A finding without a key cannot be accepted.
    func setAccepted(_ date: Date?, for finding: SecurityFinding) {
        guard let key = finding.acceptKey else { return }
        accepted.set(date, for: key, in: defaults)
        assess(devices: lastAssessedDevices)
    }

    func followAccepted(_ absorbed: [UUID: UUID]) {
        accepted.follow(absorbed, in: defaults)
        firstSeen.follow(absorbed, in: defaults)
        assess(devices: lastAssessedDevices)
    }

    /// With the saved devices gone, nothing is left that an acceptance could belong to.
    func removeAllAccepted() {
        accepted.removeAll(in: defaults)
        firstSeen.removeAll(in: defaults)
        assess(devices: lastAssessedDevices)
    }

    /// The same finding after another assessment, nil once the device no longer shows it.
    func current(_ finding: SecurityFinding) -> SecurityFinding? { findings.first { findingKey($0) == findingKey(finding) } }

    private func findingKey(_ f: SecurityFinding) -> String { "\(f.deviceID)-\(f.port ?? 0)-\(f.title)" }

    /// Loads the current threat-data status (bundled snapshot date, last
    /// successful refresh if any) without fetching anything. Called once
    /// at launch so the status line has real data before the user ever
    /// taps refresh.
    func loadThreatDataStatus() async {
        threatDataStatus = await threatDatabase.status()
        await reloadSnapshot()
    }

    /// Copies the actor's data and re-derives findings for the last device list; `assess` skips publishing when nothing changed.
    private func reloadSnapshot() async {
        snapshot = await threatDatabase.snapshot()
        assess(devices: lastAssessedDevices)
    }

    /// Starts a refresh if one isn't already running. Synchronous and
    /// MainActor-isolated, so a double tap is caught here before it ever
    /// reaches the actor's own (defense-in-depth) `.alreadyRefreshing`
    /// guard.
    func startThreatDataRefresh() {
        guard !isRefreshing else { return }
        isRefreshing = true
        refreshError = nil
        refreshTask = Task { [weak self] in
            await self?.performThreatDataRefresh()
        }
    }

    /// Cancels an in-flight refresh. Called when LAN capture starts, since
    /// a refresh's request to cisa.gov would otherwise get routed into the
    /// capture tunnel (and MITM'd by TLSInterceptor, if active); see the
    /// `isTunnelActive` pre-flight check in `performThreatDataRefresh`.
    func cancelThreatDataRefresh() {
        refreshTask?.cancel()
    }

    /// Runs the KEV phase to completion (committing and re-assessing on
    /// success) before starting the NVD phase, so a slow/flaky NVD fetch
    /// never delays the already-fast KEV update. The two phases are
    /// otherwise independent: an NVD failure never rolls back a successful
    /// KEV refresh, and vice versa - `refreshError` reflects whichever
    /// phase actually failed, preferring to surface a KEV-phase failure
    /// since that's the phase the user is more likely waiting on.
    private func performThreatDataRefresh() async {
        defer {
            isRefreshing = false
            refreshTask = nil
        }

        if await isTunnelActive() {
            refreshError = .captureActive
            return
        }

        // Stamped only when both phases finish, not on .alreadyRefreshing or a logged NVD failure.
        var kevCompleted = false
        var nvdCompleted = false
        do {
            let status = try await threatDatabase.refresh()
            kevCompleted = true
            threatDataStatus = status
            await reloadSnapshot()
        } catch let error as ThreatRefreshError {
            switch error {
            case .alreadyRefreshing:
                break
            case .cancelled:
                refreshError = .cancelledByCapture
            case .network:
                refreshError = .network
            case .badStatus, .undecodable, .implausibleFeed:
                refreshError = .unusableData
            case .persistence:
                refreshError = .saveFailed
            }
        } catch {
            refreshError = .network
        }

        do {
            let priorityManufacturers = lastAssessedDevices.compactMap(\.manufacturer)
            try await threatDatabase.refreshNVDVendorData(priorityManufacturers: priorityManufacturers)
            nvdCompleted = true
            threatDataStatus = await threatDatabase.status()
            await reloadSnapshot()
        } catch ThreatRefreshError.cancelled {
            if refreshError == nil { refreshError = .cancelledByCapture }
        } catch is CancellationError {
            if refreshError == nil { refreshError = .cancelledByCapture }
        } catch {
            logger.error("NVD vendor refresh failed: \(String(describing: error), privacy: .public)")
        }
        if kevCompleted && nvdCompleted { lastRefreshCompletedAt = Date() }
    }

    // MARK: - Computed views of findings

    /// What the Security tab lists: everything except this device's own iOS warning, which has its card instead.
    var onScreenFindings: [SecurityFinding] { findings.filter { $0.source != .thisPhone } }

    /// Findings about devices themselves that were not accepted; `advisoryFindings` are about their makers.
    func findings(_ severity: Severity) -> [SecurityFinding] { onScreenFindings.filter { $0.severity == severity && $0.source != .vendorAdvisory && $0.acceptedAt == nil } }
    var criticalFindings: [SecurityFinding] { findings(.critical) }
    var warningFindings: [SecurityFinding] { findings(.warning) }
    var informationalFindings: [SecurityFinding] { findings(.informational) }
    /// Critical first, then warnings.
    var vulnerableFindings: [SecurityFinding] { onScreenFindings.filter(\.countsAsWarning).sorted(by: Self.isWorse) }
    var acceptedFindings: [SecurityFinding] { onScreenFindings.filter { $0.acceptedAt != nil }.sorted(by: Self.isWorse) }
    var advisoryFindings: [SecurityFinding] { onScreenFindings.filter { $0.source == .vendorAdvisory } }

    /// Every open finding about a device, worst first.
    var openFindings: [SecurityFinding] { Severity.worstFirst.flatMap(findings).sorted(by: Self.isWorse) }

    /// The same finding on several devices, in the order each title first appears.
    nonisolated static func groupedByTitle(_ findings: [SecurityFinding]) -> [(title: String, findings: [SecurityFinding])] {
        var order: [String] = [], groups: [String: [SecurityFinding]] = [:]
        for finding in findings {
            if groups[finding.title] == nil { order.append(finding.title) }
            groups[finding.title, default: []].append(finding)
        }
        return order.map { ($0, groups[$0] ?? []) }
    }

    /// Devices with a warning or critical finding about the device itself. Excludes `.vendorAdvisory` (a
    /// vendor-name match is not a confirmed vulnerability on this device) and informational findings.
    var vulnerableDeviceIDs: Set<UUID> { findings.vulnerableDeviceIDs }

    var vulnerableDeviceCount: Int { vulnerableDeviceIDs.count }

    /// One device's status from the current findings; the map and the widget snapshot share it.
    func status(of device: DiscoveredDevice) -> SecurityStatus {
        let own = findings.filter { $0.deviceID == device.id }
        return SecurityStatus.of(findings: own, coverage: device.probeCoverage)
    }

    /// Devices whose probes ran and that carry no finding at all.
    func secureDeviceCount(among devices: [DiscoveredDevice]) -> Int {
        devices.filter { status(of: $0) == .noFindings }.count
    }

    /// Worst first, and maker advisories last.
    private static func isWorse(_ a: SecurityFinding, _ b: SecurityFinding) -> Bool {
        func rank(_ finding: SecurityFinding) -> Int { finding.source == .vendorAdvisory ? -1 : finding.severity.rawValue }
        // Sorting is not promised to keep equal items in order, and a list must not shuffle.
        return (rank(a), b.title, b.deviceName) > (rank(b), a.title, a.deviceName)
    }

    var findingsByDevice: [(deviceName: String, deviceIcon: String, findings: [SecurityFinding])] {
        Self.groupedByDevice(onScreenFindings)
    }

    private static func groupedByDevice(_ findings: [SecurityFinding]) -> [(deviceName: String, deviceIcon: String, findings: [SecurityFinding])] {
        var dict: [String: [SecurityFinding]] = [:]
        for f in findings { dict[f.deviceName, default: []].append(f) }
        return dict
            .map { name, group -> (String, String, [SecurityFinding]) in
                let icon = group.first?.deviceIcon ?? "questionmark.circle"
                let sorted = group.sorted(by: Self.isWorse)
                return (name, icon, sorted)
            }
            .sorted { $0.0 < $1.0 }
    }

    /// The full report, including this device's own iOS warning, which comes first.
    var report: SecurityReport {
        let groups = Self.groupedByDevice(findings.filter { $0.source == .thisPhone }) + findingsByDevice
        return SecurityReport(generatedAt: Date(), scannedAt: scannedAt,
                              threatData: threatDataStatus?.summary().text ?? "CISA exploit data: not yet loaded.",
                              vendorCount: threatDataStatus?.vendorCount ?? 0, nvdVendorCount: threatDataStatus?.nvdVendorCount ?? 0,
                              coverage: coverage, vulnerableDevices: vulnerableDeviceCount,
                              groups: groups.map { SecurityReport.Group(deviceName: $0.deviceName, rawName: $0.findings.first?.rawName, vendor: $0.findings.first?.vendor, findings: $0.findings) })
    }

    var exportText: String { report.text }

    // MARK: - Private assessment layers

    /// A new name or issuer is a warning; a device renewing its own certificate is only worth a note.
    /// A network without real encryption is a warning on its router, the one device that stands for it.
    private func wifiFindings(router device: DiscoveredDevice) -> [SecurityFinding] {
        guard let wifi else { return [] }
        let title: String, description: String
        switch wifi.security {
        case .open:
            title = "Wi-Fi Has No Password"
            description = "iOS reports \"\(wifi.ssid)\" as an open network. Anyone in range can join it, and may be able to read traffic that is not encrypted, such as HTTP and DNS."
        case .wep:
            title = "Wi-Fi Uses WEP"
            description = "iOS reports that \"\(wifi.ssid)\" uses WEP. WEP can be broken in minutes, so anyone in range may join it and read traffic that is not encrypted."
        case .personal, .enterprise, nil:
            return []
        }
        return [SecurityFinding(deviceID: device.id, deviceName: Self.findingName(device), deviceIcon: device.shownIcon, rawName: Self.rawName(device),
                                severity: .warning, title: title, description: description,
                                recommendation: "Turn on WPA3 or WPA2 in the router's Wi-Fi settings. On a network that is not yours, use HTTPS or a VPN.", source: .wifi,
                                weakness: wifi.security == .wep ? .brokenCryptography : nil,
                                acceptKey: device.saved.map { AcceptedFindings.key(record: $0.recordID, port: 0, title: title) })]
    }

    private func certificateFindings(device: DiscoveredDevice) -> [SecurityFinding] {
        let changes = (certificateChanges[device.id] ?? []).sorted { $0.port < $1.port }
        let warned = changes.filter { $0.identityChanged == true }, noted = changes.filter { $0.identityChanged != true }
        func finding(_ severity: Severity, _ title: String, _ description: String, _ recommendation: String) -> SecurityFinding {
            SecurityFinding(deviceID: device.id, deviceName: Self.findingName(device), deviceIcon: device.shownIcon, rawName: Self.rawName(device),
                            severity: severity, title: title, description: description, recommendation: recommendation, source: .portRule)
        }
        func ports(_ changes: [CertificateChange]) -> String {
            (changes.count == 1 ? "Port " : "Ports ") + changes.map { String($0.port) }.joined(separator: ", ")
        }
        var out: [SecurityFinding] = []
        if !warned.isEmpty {
            out.append(finding(.warning, "Certificate Changed",
                               "\(ports(warned)): the certificate has a different name or issuer than last scan. This can follow a reset or a new setup.",
                               "If you did not expect it, check that this address still belongs to the same device before you sign in."))
        }
        if !noted.isEmpty {
            let same = noted.allSatisfy { $0.identityChanged == false }
            out.append(finding(.informational, "Certificate Renewed",
                               (same ? "\(ports(noted)): new certificate with the same name and issuer as last scan. Many devices make a new one when they restart or update."
                                    : "\(ports(noted)): different certificate than last scan. The earlier name and issuer were not stored, so they cannot be compared.")
                                + " A copied certificate can look the same, so this does not prove it is the same device.",
                               "No action needed if the device restarted, updated or renewed its certificate."))
        }
        return out
    }

    /// The text on a page that lists several devices: a login that only some of them ask for is not claimed for all.
    static func groupText(_ findings: [SecurityFinding]) -> String {
        findings.contains { $0.description == rtspOpenText } ? rtspOpenText : findings.first?.description ?? ""
    }

    private func portFindings(device: DiscoveredDevice) -> [SecurityFinding] {
        let name = Self.findingName(device)
        let icon = device.shownIcon, rawName = Self.rawName(device)
        return device.openPorts.flatMap { port -> [SecurityFinding] in
            guard let base = portRules[port] else { return [] }
            var (sev, title, rule, ruleRec) = base
            func fact(_ label: String) -> String? { device.facts.first { $0.port == port && $0.appLabel == label }?.value }
            let isLogin = fact(DeviceFact.loginPage) != nil
            if [80, 8080].contains(port), isLogin {
                sev = .warning
                title = Self.httpLoginTitle
                rule = "An admin or login page answers on port \(port) without encryption. Whoever can capture this traffic can read a password sent to it."
                ruleRec = "Open the page over HTTPS if the device offers it. Turn on its HTTPS redirect."
            } else if port == 443, !isLogin {
                title = Self.httpsServiceTitle
                rule = "An encrypted web service answers on port 443."
                ruleRec = "Confirm this is an intended service."
            } else if port == 554, fact(DeviceFact.status)?.split(separator: " ").dropFirst().first == "401" {
                rule = "Port 554 is open and asks for a login. Anyone on this network with the password can watch this camera or stream."
            }
            // The title stays, so the finding keeps its identity.
            if [443, 8443].contains(port), let error = fact(DeviceFact.tlsError) { rule = "Port \(port) is open; the TLS handshake failed: \(error)." }
            // A web port that only answers with a redirect to https:// keeps its title (so the finding keeps its identity) but is described as that.
            var desc = rule, rec = ruleRec
            var weakness: Weakness? = [21, 23].contains(port) || title == Self.httpLoginTitle ? .cleartext : nil
            if [80, 8080].contains(port), let location = device.httpRedirectByPort[port], location.lowercased().hasPrefix("https://") {
                desc = "Port \(port) answers with a redirect to \(location). Only the first request travels unencrypted."
                rec = "Confirm the HTTPS interface uses a strong password."
                weakness = nil
            }
            func finding(_ severity: Severity, _ title: String, _ description: String, _ recommendation: String, _ weakness: Weakness?) -> SecurityFinding {
                let keyTitle = [Self.httpsServiceTitle: base.1, Self.httpLoginTitle: Self.httpLoginKeyTitle][title] ?? title
                return SecurityFinding(
                    deviceID: device.id, deviceName: name, deviceIcon: icon, rawName: rawName,
                    severity: severity, title: title, description: description,
                    recommendation: recommendation, source: .portRule, port: port, weakness: weakness,
                    acceptKey: device.saved.map { AcceptedFindings.key(record: $0.recordID, port: port, title: keyTitle) }
                )
            }
            var found = [finding(sev, title, desc, rec, weakness)]
            if port == 22, let legacy = fact(DeviceFact.legacySSH) {
                found.append(finding(.informational, Self.legacySSHTitle,
                                     "This SSH server still offers algorithms that are weak by current standards: \(legacy). A current client picks a stronger one when both sides have it.",
                                     "Update the firmware. Remove these algorithms in the SSH server settings if they can be changed.", .brokenCryptography))
            }
            return found
        }
    }

    private func bonjourFindings(device: DiscoveredDevice) -> [SecurityFinding] {
        let name = Self.findingName(device)
        let icon = device.shownIcon
        return device.bonjourServices.compactMap { svc -> SecurityFinding? in
            guard let (sev, title, desc, rec) = bonjourRules[svc.serviceType] else { return nil }
            return SecurityFinding(
                deviceID: device.id, deviceName: name, deviceIcon: icon, rawName: Self.rawName(device),
                severity: sev, title: title, description: desc,
                recommendation: rec, source: .bonjourRule
            )
        }
    }

    /// The only per-device CVE source: a manufacturer-name match against
    /// live KEV/NVD data (`vendorAdvisoryFinding`). There used to also be a
    /// per-Bonjour-service lookup against a static 5-CVE map
    /// (`_telnet._tcp`/`_rfb._tcp`/`_vnc._tcp`/`_ftp._tcp`) that stamped
    /// every match `.critical` regardless of which server was actually
    /// running - e.g. any `_ftp._tcp` device got flagged for the vsftpd
    /// 2.3.4 backdoor whether or not it ran vsftpd at all - duplicating the
    /// `bonjourRules` exposure finding that already correctly flags "FTP
    /// exposed" for the same device. Removed rather than fixed in place:
    /// nothing here can confirm which server software a device runs without
    /// the banner-capture work tracked as a separate follow-up.
    private func threatFindings(device: DiscoveredDevice) -> [SecurityFinding] {
        let name = Self.findingName(device)
        let icon = device.shownIcon
        var results: [SecurityFinding] = []
        if let advisory = vendorAdvisoryFinding(device: device, name: name, icon: icon) {
            results.append(advisory)
        }
        return results
    }

    /// One grouped finding per device per vendor - never one per CVE - since
    /// a manufacturer-name match only means "this vendor has actively
    /// exploited (KEV) or otherwise known (NVD) vulnerabilities somewhere in
    /// its line," not that this specific device runs the affected
    /// model/firmware. Group severity is the max across matches: any KEV
    /// match or NVD CRITICAL/HIGH match makes the group `.warning`; if only
    /// NVD MEDIUM matches exist, `.informational`. Never `.critical`, and
    /// always excluded from `vulnerableDeviceCount` - the source-level
    /// tiering is otherwise invisible once grouped, so the description
    /// spells out the breakdown explicitly.
    private func vendorAdvisoryFinding(device: DiscoveredDevice, name: String, icon: String) -> SecurityFinding? {
        guard let matches = snapshot?.vendorAdvisory(manufacturer: device.manufacturer), !matches.isEmpty else { return nil }
        let vendorName = matches[0].vendorDisplayName

        let kevMatches = matches.filter { $0.source == .kev }
        let nvdHighMatches = matches.filter {
            $0.source == .nvd && ["CRITICAL", "HIGH"].contains($0.cvssBaseSeverity?.uppercased() ?? "")
        }
        let nvdMediumMatches = matches.filter {
            $0.source == .nvd && $0.cvssBaseSeverity?.uppercased() == "MEDIUM"
        }
        let severity: Severity = (!kevMatches.isEmpty || !nvdHighMatches.isEmpty) ? .warning : .informational

        func entries(_ vendorFindings: [VendorFinding]) -> [CVETierEntry] {
            // Newest first; numeric order puts CVE-2024-10000 after CVE-2024-9999.
            vendorFindings.map { CVETierEntry(cveID: $0.cveID, title: $0.title) }
                .sorted { $0.cveID.compare($1.cveID, options: .numeric) == .orderedDescending }
        }
        var cveTiers: [CVETier] = []
        if !kevMatches.isEmpty {
            cveTiers.append(CVETier(label: "\(kevMatches.count) KEV", severity: .critical, entries: entries(kevMatches)))
        }
        if !nvdHighMatches.isEmpty {
            cveTiers.append(CVETier(label: "\(nvdHighMatches.count) High/Crit", severity: .warning, entries: entries(nvdHighMatches)))
        }
        if !nvdMediumMatches.isEmpty {
            cveTiers.append(CVETier(label: "\(nvdMediumMatches.count) Medium", severity: .informational, entries: entries(nvdMediumMatches)))
        }

        let plural = matches.count == 1 ? "vulnerability" : "vulnerabilities"
        let queryValueAllowed = CharacterSet.urlQueryAllowed.subtracting(CharacterSet(charactersIn: "&+=?#"))
        let encodedVendorName = vendorName.addingPercentEncoding(withAllowedCharacters: queryValueAllowed) ?? vendorName
        let referenceURL = kevMatches.isEmpty
            ? URL(string: "https://nvd.nist.gov/vuln/search/results?query=\(encodedVendorName)")
            : URL(string: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=\(encodedVendorName)")

        return SecurityFinding(
            deviceID: device.id, deviceName: name, deviceIcon: icon, rawName: Self.rawName(device),
            severity: severity,
            title: "\(vendorName): known \(plural)",
            description: "This device's manufacturer (\(vendorName)) has \(matches.count) known \(plural). This flags the vendor, not a confirmed issue on this specific device.",
            recommendation: "Check this device's exact model and firmware version against \(vendorName)'s published security advisories, and update if a patch is available.",
            source: .vendorAdvisory,
            cveID: nil,
            referenceURL: referenceURL,
            cveTiers: cveTiers
        )
    }
}

extension Array where Element == SecurityFinding {
    /// Single source of truth for "vulnerable device", shared by the header and the Security tab.
    /// This device's own iOS warning is not a scanned device, so it does not count.
    var vulnerableDeviceIDs: Set<UUID> {
        Set(filter(\.countsAsWarning).map(\.deviceID))
    }
}
