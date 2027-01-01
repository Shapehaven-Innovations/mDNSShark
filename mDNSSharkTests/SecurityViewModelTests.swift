// mDNSSharkTests/SecurityViewModelTests.swift
import Testing
import Foundation
import DeviceFingerprint
import Combine
@testable import mDNSShark

@MainActor
@Suite("SecurityViewModel threat-data refresh")
struct SecurityViewModelTests {

    private func makeDevice(manufacturer: String? = nil) -> DiscoveredDevice {
        DiscoveredDevice(
            hostname: "test-nas",
            ipAddress: "192.168.1.50",
            manufacturer: manufacturer,
            bonjourServices: [
                BonjourService(serviceType: "_ftp._tcp", serviceName: "test-nas", port: 21)
            ]
        )
    }

    private func makeViewModel(
        cacheStore: ThreatCacheStoring = MockThreatCacheStore(),
        fetchFeed: @escaping KEVFeedFetcher = { throw StubError() },
        isTunnelActive: @escaping @Sendable () async -> Bool = { false },
        osVersion: OperatingSystemVersion = OperatingSystemVersion(majorVersion: 27, minorVersion: 3, patchVersion: 1)
    ) -> SecurityViewModel {
        let db = ThreatDatabase(
            bundledKEVData: Fixture.bundledKEVJSON,
            nistMapData: Fixture.nistMapJSON,
            cacheStore: cacheStore,
            fetchFeed: fetchFeed
        )
        return SecurityViewModel(threatDatabase: db, isTunnelActive: isTunnelActive,
                                 osVersion: osVersion, isPad: false, machine: "iPhone12,1")
    }

    @Test("a finding carries its device's vendor, and the report names it once per device")
    func vendorOnFindings() throws {
        let vm = makeViewModel()
        let nas = DiscoveredDevice(hostname: "nas", ipAddress: "192.168.1.50", manufacturer: "Example Co., Ltd.", openPorts: [22, 23], probesSettled: true)
        let other = DiscoveredDevice(hostname: "other", ipAddress: "192.168.1.51", openPorts: [23], probesSettled: true)
        vm.assess(devices: [nas, other])
        #expect(vm.findings.filter { $0.deviceID == nas.id }.allSatisfy { $0.vendor == "Example Co., Ltd." })
        #expect(vm.findings.filter { $0.deviceID == other.id }.allSatisfy { $0.vendor == nil })
        #expect(vm.exportText.components(separatedBy: "Vendor: Example Co., Ltd.").count == 2)
        let telnet = vm.findings.filter { $0.port == 23 }
        let one = try #require(telnet.first { $0.deviceID == nas.id })
        #expect(FindingDetailView.shareText(one).contains("Vendor: Example Co., Ltd."))
        let row = FindingRowText(finding: one)
        #expect(row.device == "nas · 192.168.1.50" && row.vendor == "Example Co., Ltd." && row.facts == "port 23 · CWE-319")
        let group = FindingRowText(finding: one, group: telnet)
        #expect(group.device == "2 devices" && group.vendor == "Example Co., Ltd." && group.facts == "port 23 · CWE-319")
        #expect(FindingRowText(finding: one, showDeviceName: false) == FindingRowText(finding: one, group: [one], showDeviceName: false))
        #expect(FindingRowText(finding: one, showDeviceName: false).vendor.isEmpty)
    }

    @Test("a vendor found after the finding reaches it without changing the row's identity")
    func lateVendor() {
        let vm = makeViewModel()
        var nas = DiscoveredDevice(hostname: "nas", ipAddress: "192.168.1.50", openPorts: [23], probesSettled: true)
        vm.assess(devices: [nas])
        let before = vm.findings.map(\.id)
        nas.manufacturer = "Example"
        vm.assess(devices: [nas])
        #expect(vm.findings.map(\.id) == before && vm.findings.allSatisfy { $0.vendor == "Example" })
    }

    @Test("Wi-Fi without real encryption is a warning on the router only", arguments: [WiFiSecurity.open, .wep, .personal, .enterprise, nil])
    func wifiSecurity(_ security: WiFiSecurity?) {
        let vm = makeViewModel()
        var router = DiscoveredDevice(hostname: "router", ipAddress: "192.168.1.1", probesSettled: true)
        router.isDefaultGateway = true
        vm.assess(devices: [router, DiscoveredDevice(hostname: "nas", ipAddress: "192.168.1.50", probesSettled: true)])
        vm.wifi = WiFiNetwork(ssid: "Example", security: security)
        let weak = security == .open || security == .wep
        #expect(vm.warningFindings.map(\.deviceID) == (weak ? [router.id] : []))
        #expect(vm.warningFindings.allSatisfy { $0.source == .wifi && $0.description.contains("Example") && $0.weakness == (security == .wep ? .brokenCryptography : nil) })
        vm.wifi = nil
        #expect(vm.warningFindings.isEmpty)
    }

    @Test("a certificate with a new name or issuer is a warning, a renewed one is informational")
    func certificateChangeSeverity() {
        let vm = makeViewModel()
        let device = DiscoveredDevice(hostname: "nas", ipAddress: "192.168.1.50", probesSettled: true)
        vm.assess(devices: [device])
        let before = vm.status(of: device)
        vm.certificateChanges = [device.id: [CertificateChange(port: 8443, identityChanged: false), CertificateChange(port: 443, identityChanged: false)]]
        #expect(vm.findings.map(\.severity) == [.informational])
        #expect(vm.findings.first?.description.hasPrefix("Ports 443, 8443: new certificate with the same name and issuer") == true)
        #expect(vm.findings.first?.description.contains("A copied certificate can look the same") == true)
        #expect(vm.status(of: device) == .informational && before == .noFindings)

        vm.certificateChanges = [device.id: [CertificateChange(port: 443, identityChanged: nil)]]
        #expect(vm.findings.first?.severity == .informational)
        #expect(vm.findings.first?.description.contains("were not stored") == true)

        vm.certificateChanges = [device.id: [CertificateChange(port: 443, identityChanged: true), CertificateChange(port: 8443, identityChanged: false)]]
        #expect(vm.warningFindings.map(\.title) == ["Certificate Changed"])
        #expect(vm.warningFindings.first?.description.hasPrefix("Port 443: ") == true)
        #expect(vm.informationalFindings.map(\.title) == ["Certificate Renewed"])
        #expect(vm.status(of: device) != before)
        vm.certificateChanges = [:]
        #expect(vm.findings.isEmpty)
    }

    // 13. Capture active: fetcher never called, .captureActive, isRefreshing resets
    @Test("refresh is skipped entirely while the capture tunnel is active")
    func skipsRefreshDuringCapture() async throws {
        // Pre-released with its default `.failure(StubError())` result, so a
        // call would throw immediately; the assertion is that none happens.
        let gate = GatedFetcher()
        await gate.release()
        let vm = makeViewModel(
            fetchFeed: { try await gate.fetch() },
            isTunnelActive: { true }
        )
        vm.startThreatDataRefresh()
        try await waitUntil { !vm.isRefreshing }
        #expect(await gate.callCount == 0)
        #expect(vm.refreshError == .captureActive)
        #expect(!vm.isRefreshing)
    }

    // 14. Double tap calls the fetcher once
    @Test("a double tap only triggers one fetch")
    func doubleTapFetchesOnce() async throws {
        let gate = GatedFetcher()
        await gate.setResult(.success((Fixture.liveFeedJSON(matching: []), Fixture.httpResponse())))
        let vm = makeViewModel(fetchFeed: { try await gate.fetch() })

        vm.startThreatDataRefresh()
        vm.startThreatDataRefresh()
        // Wait for the first fetch to reach the gate, then give a second call time to show up.
        for _ in 0..<1000 where await gate.callCount == 0 { try await Task.sleep(nanoseconds: 10_000_000) }
        try await Task.sleep(nanoseconds: 50_000_000)
        #expect(await gate.callCount == 1)

        await gate.release()
        try await waitUntil { !vm.isRefreshing }
    }

    // 15. Success re-runs assess() with the refreshed data
    @Test("a successful refresh re-assesses the last-scanned devices")
    func successRerunsAssess() async throws {
        // Bundled data only has CVE-2023-3333 for ASUS; the refresh adds a
        // second ASUS-claimed CVE the bundle never had.
        let feed = Fixture.liveFeedJSON(catalogVersion: "2026.03.01", matching: [
            ("CVE-2023-3333", "ASUS Router RCE", "desc"),
            ("CVE-2026-4444", "ASUS New Bug", "new desc"),
        ], vendorProjects: ["ASUS", "ASUS"])
        let vm = makeViewModel(fetchFeed: immediateFetcher { (feed, Fixture.httpResponse()) })
        await vm.loadThreatDataStatus()

        let device = makeDevice(manufacturer: "ASUS")
        vm.assess(devices: [device])
        // Before refresh: only the bundled CVE is known.
        let before = vm.findings.first { $0.source == .vendorAdvisory }
        let beforeIDs = before?.cveTiers.flatMap(\.cveIDs) ?? []
        #expect(beforeIDs.contains("CVE-2023-3333") == true)
        #expect(beforeIDs.contains("CVE-2026-4444") == false)

        vm.startThreatDataRefresh()
        try await waitUntil { !vm.isRefreshing }

        let after = vm.findings.first { $0.source == .vendorAdvisory }
        let afterIDs = after?.cveTiers.flatMap(\.cveIDs) ?? []
        #expect(afterIDs.contains("CVE-2023-3333") == true)
        #expect(afterIDs.contains("CVE-2026-4444") == true)
    }

    // 16. Failure leaves threatDataStatus unchanged and resets isRefreshing
    @Test("a failed refresh leaves threatDataStatus unchanged")
    func failureLeavesStatusUnchanged() async throws {
        let vm = makeViewModel(fetchFeed: { throw URLError(.notConnectedToInternet) })
        await vm.loadThreatDataStatus()
        let before = vm.threatDataStatus

        vm.startThreatDataRefresh()
        try await waitUntil { !vm.isRefreshing }

        #expect(vm.threatDataStatus == before)
        #expect(vm.refreshError == .network)
        #expect(!vm.isRefreshing)
    }

    // 17. cancelThreatDataRefresh() during a gated fetch gives .cancelledByCapture, no save
    @Test("cancelling mid-fetch surfaces .cancelledByCapture and saves nothing")
    func cancelMidFetch() async throws {
        let gate = GatedFetcher()
        let store = MockThreatCacheStore()
        let vm = makeViewModel(cacheStore: store, fetchFeed: { try await gate.fetch() })

        vm.startThreatDataRefresh()
        try await Task.sleep(nanoseconds: 20_000_000)
        vm.cancelThreatDataRefresh()
        try await waitUntil { !vm.isRefreshing }

        #expect(vm.refreshError == .cancelledByCapture)
        #expect(store.lastSaved == nil)
    }

    // Bug #1 regression: a device with a Bonjour service AND a
    // vendor-matched manufacturer must never get a .critical finding from
    // the manufacturer match - only the vendor-advisory path can produce a
    // manufacturer-driven finding, and it's always .warning, grouped into
    // exactly one finding regardless of how many CVEs or services matched.
    @Test("a vendor-matched manufacturer never produces a critical finding, even with a matching service")
    func manufacturerMatchNeverCritical() async throws {
        let vm = makeViewModel()
        await vm.loadThreatDataStatus()
        let device = DiscoveredDevice(
            hostname: "asus-router",
            ipAddress: "192.168.1.1",
            manufacturer: "ASUSTek COMPUTER INC.",
            bonjourServices: [
                BonjourService(serviceType: "_ftp._tcp", serviceName: "asus-router", port: 21)
            ]
        )
        vm.assess(devices: [device])

        let vendorFindings = vm.findings.filter { $0.source == .vendorAdvisory }
        #expect(vendorFindings.count == 1)
        #expect(vendorFindings.allSatisfy { $0.severity == .warning })
        #expect(!vm.findings.contains { $0.source == .vendorAdvisory && $0.severity == .critical })
    }

    // Issue #17: a port 80 that only redirects to https is described as that.
    @Test("an open port 80 that redirects to https says so, one that does not keeps the plain text, and the finding keeps its title")
    func port80RedirectWording() {
        let vm = makeViewModel()
        var plain = DiscoveredDevice(hostname: "router", ipAddress: "192.168.1.1", openPorts: [80])
        vm.assess(devices: [plain])
        let plainFinding = vm.findings.first { $0.title == "HTTP Service" }
        #expect(plainFinding?.description.hasPrefix("Unencrypted HTTP service") == true)

        plain.httpRedirectByPort = [80: "https://192.168.1.1/"]
        vm.assess(devices: [plain])
        let redirect = vm.findings.first { $0.title == "HTTP Service" }
        #expect(redirect?.description.contains("redirect to https://192.168.1.1/") == true)
        #expect(redirect?.severity == .informational)

        plain.httpRedirectByPort = [80: "http://192.168.1.1:8080/"]
        vm.assess(devices: [plain])
        #expect(vm.findings.first { $0.title == "HTTP Service" }?.description.hasPrefix("Unencrypted HTTP service") == true)
        plain.httpRedirectByPort = [80: "/login"]
        vm.assess(devices: [plain])
        #expect(vm.findings.first { $0.title == "HTTP Service" }?.description.hasPrefix("Unencrypted HTTP service") == true)
    }

    @Test("a TLS port whose handshake failed is not called an encrypted service")
    func failedHandshakeWording() {
        let vm = makeViewModel()
        func finding(_ port: Int, _ error: String?) -> SecurityFinding? {
            var device = DiscoveredDevice(hostname: "nas", ipAddress: "192.168.1.8", openPorts: [port])
            device.facts = [DeviceFact(label: DeviceFact.tlsError, value: error, source: .portBanner, port: port)].compactMap { $0 }
            vm.assess(devices: [device])
            return vm.findings.first { $0.port == port }
        }
        #expect(finding(443, "-9806")?.description == "Port 443 is open; the TLS handshake failed: -9806.")
        #expect(finding(8443, "No answer")?.description == "Port 8443 is open; the TLS handshake failed: No answer.")
        #expect(finding(443, nil)?.description == "An encrypted web service answers on port 443.")
        #expect(finding(443, "-9806")?.title == finding(443, nil)?.title)
    }

    @Test("a login page over HTTP is a warning, over HTTPS an admin interface, and a page with no login is neither")
    func webPortTitles() {
        let vm = makeViewModel()
        func titles(_ port: Int, login: Bool) -> [String] {
            var device = DiscoveredDevice(hostname: "router", ipAddress: "192.168.1.1", openPorts: [port])
            device.facts = login ? [DeviceFact(label: DeviceFact.loginPage, value: "Title: Admin Panel", source: .portBanner, port: port)].compactMap { $0 } : []
            vm.assess(devices: [device])
            return vm.findings.filter { $0.source == .portRule }.map { "\($0.severity.label) \($0.title)" }
        }
        #expect(titles(80, login: true) == ["Warning Cleartext HTTP Login"] && titles(8080, login: true) == ["Warning Cleartext HTTP Login"])
        #expect(titles(80, login: false).first?.hasSuffix("HTTP Service") == true && vm.vulnerableFindings.isEmpty)
        #expect(titles(443, login: true).first?.hasSuffix("HTTPS Admin Interface") == true)
        #expect(titles(443, login: false).first?.hasSuffix("HTTPS Service") == true)

        var both = DiscoveredDevice(hostname: "router", ipAddress: "192.168.1.1", openPorts: [80, 8080, 443])
        both.saved = LANSaved(record: LANRecord(firstSeen: Date(), lastSeen: Date()))
        vm.assess(devices: [both])
        let key = vm.findings.first { $0.port == 443 }?.acceptKey
        both.facts = [80, 8080, 443].compactMap { DeviceFact(label: DeviceFact.loginPage, value: "Password field", source: .portBanner, port: $0) }
        vm.assess(devices: [both])
        #expect(vm.vulnerableFindings.compactMap(\.port).sorted() == [80, 8080], "one per port")
        #expect(key != nil && vm.findings.first { $0.port == 443 }?.acceptKey == key)
    }

    @Test("a CWE number is given only where the weakness was seen, and an accepted login page stays accepted under its new name")
    func weaknesses() {
        let vm = makeViewModel()
        var device = DiscoveredDevice(hostname: "router", ipAddress: "192.168.1.1", openPorts: [21, 22, 23, 80, 445])
        let record = LANRecord(firstSeen: Date(), lastSeen: Date())
        device.saved = LANSaved(record: record)
        func weakness(_ title: String) -> Weakness? { vm.findings.first { $0.title == title }?.weakness }
        vm.assess(devices: [device])
        #expect(vm.findings.filter { $0.weakness != nil }.map(\.title).sorted() == ["FTP Exposed", "Telnet Exposed"])

        device.facts = [DeviceFact(label: DeviceFact.loginPage, value: "Password field", source: .portBanner, port: 80),
                        DeviceFact(label: DeviceFact.legacySSH, value: "ssh-rsa", source: .portBanner, port: 22)].compactMap { $0 }
        vm.assess(devices: [device])
        #expect(weakness("Cleartext HTTP Login") == .cleartext && weakness("Legacy SSH Algorithms") == .brokenCryptography && weakness("SSH Exposed") == nil)
        #expect(vm.findings.first { $0.port == 80 }?.acceptKey == AcceptedFindings.key(record: record.id, port: 80, title: "Admin Page over HTTP"))
        #expect(vm.exportText.contains("Weakness: CWE-319 Cleartext Transmission of Sensitive Information - https://cwe.mitre.org/data/definitions/319.html"))

        device.httpRedirectByPort = [80: "https://192.168.1.1/"]
        vm.assess(devices: [device])
        #expect(vm.findings.contains { $0.title == "Cleartext HTTP Login" && $0.weakness == nil }, "a redirect sends no password in cleartext")
    }

    @Test("a label the device chose never makes or changes a finding")
    func deviceChosenLabels() {
        let vm = makeViewModel()
        var device = DiscoveredDevice(hostname: "a", ipAddress: "192.168.1.51", openPorts: [22, 80], probesSettled: true)
        func summary() -> [String] { vm.assess(devices: [device]); return vm.findings.map { "\($0.title) \($0.severity) \($0.description)" } }
        let before = summary()
        device.facts = [DeviceFact(label: DeviceFact.loginPage, value: "x", source: .portBanner, port: 80, part: .header, isDeviceLabel: true),
                        DeviceFact(label: DeviceFact.legacySSH, value: "x", source: .portBanner, port: 22, isDeviceLabel: true)].compactMap { $0 }
        #expect(device.facts.count == 2 && summary() == before)
    }

    @Test("legacy SSH algorithms are their own informational finding and name what was offered")
    func legacySSH() {
        let vm = makeViewModel()
        var device = DiscoveredDevice(hostname: "router", ipAddress: "192.168.1.1", openPorts: [22])
        vm.assess(devices: [device])
        #expect(vm.findings.filter { $0.source == .portRule }.map(\.title) == ["SSH Exposed"])
        device.facts = [DeviceFact(label: DeviceFact.legacySSH, value: "ssh-rsa", source: .portBanner, port: 22)].compactMap { $0 }
        vm.assess(devices: [device])
        let legacy = vm.findings.first { $0.title == "Legacy SSH Algorithms" }
        #expect(legacy?.severity == .informational && legacy?.description.contains(": ssh-rsa.") == true)
        #expect(vm.vulnerableFindings.map(\.title) == ["SSH Exposed"])
        #expect(vm.exportText.contains("Not verified: Which login methods it accepts"))
    }

    @Test("a finding is new only on a device known before, in a scan after the first one")
    func firstSeenAndNew() throws {
        let suite = "SecurityViewModelTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite)); defer { defaults.removePersistentDomain(forName: suite) }
        let database = ThreatDatabase(bundledKEVData: Fixture.bundledKEVJSON, nistMapData: Fixture.nistMapJSON, cacheStore: MockThreatCacheStore(), fetchFeed: { throw StubError() })
        let vm = SecurityViewModel(threatDatabase: database, isTunnelActive: { false }, osVersion: OperatingSystemVersion(majorVersion: 27, minorVersion: 3, patchVersion: 1), isPad: false, machine: "iPhone12,1", defaults: defaults)
        let start = Date()
        var server = DiscoveredDevice(hostname: "server", ipAddress: "192.168.1.70", openPorts: [22])
        server.saved = LANSaved(record: LANRecord(firstSeen: start.addingTimeInterval(-100), lastSeen: start))
        vm.assess(devices: [server])
        #expect(vm.findings.allSatisfy { $0.firstSeen == nil && !$0.isNew }, "rows restored at launch are no scan")
        vm.assess(devices: [server], scannedAt: start)
        #expect(vm.findings.first { $0.port == 22 }?.firstSeen != nil && vm.findings.allSatisfy { !$0.isNew })

        let second = Date().addingTimeInterval(60)
        server.openPorts = [22, 23]
        var guest = DiscoveredDevice(hostname: "guest", ipAddress: "192.168.1.71", openPorts: [23])
        guest.saved = LANSaved(record: LANRecord(firstSeen: second, lastSeen: second))
        vm.assess(devices: [server, guest], scannedAt: second)
        #expect(vm.findings.filter(\.isNew).map { "\($0.deviceName) \($0.port ?? 0)" } == ["server · 192.168.1.70 23"])
        vm.assess(devices: [server, guest], scannedAt: second.addingTimeInterval(60))
        #expect(vm.findings.allSatisfy { !$0.isNew })
        vm.removeAllAccepted()
        #expect(defaults.dictionary(forKey: AcceptedFindings.firstSeenKey)?.isEmpty != false || vm.findings.allSatisfy { !$0.isNew })
    }

    @Test("the login methods an SSH server names stay on its finding until the next scan")
    func loginMethodsCheck() async {
        let vm = makeViewModel()
        let device = DiscoveredDevice(hostname: "router", ipAddress: "192.168.1.1", openPorts: [22]), start = Date()
        vm.assess(devices: [device], scannedAt: start)
        await vm.checkLoginMethods(of: device) { ip in
            (ip == "192.168.1.1" ? .methods(["publickey", "password"]) : .unsupported, .init())
        }
        let ssh = vm.findings.first { $0.port == 22 }
        #expect(ssh?.loginMethods == "publickey, password" && ssh?.notVerified.contains("Which login methods it accepts") == false)
        #expect(vm.exportText.contains("Login methods: publickey, password") && vm.checkingLogin.isEmpty)
        vm.assess(devices: [device])
        #expect(vm.findings.first { $0.port == 22 }?.loginMethods != nil)
        await vm.checkLoginMethods(of: device) { _ in (.failed("No answer in time"), .init()) }
        let failed = vm.findings.first { $0.port == 22 }
        #expect(failed?.loginMethods == "Not known: No answer in time" && failed?.notVerified.first == "Which login methods it accepts")
        vm.assess(devices: [device], scannedAt: start.addingTimeInterval(9))
        #expect(vm.findings.first { $0.port == 22 }?.loginMethods == nil)
        var received = SSHLoginMethods.Received()
        received.banner = "Staff only"
        let kept = await vm.checkLoginMethods(of: device) { [received] _ in (.unsupported, received) }
        #expect(kept == received)
        // A scan that began meanwhile drops what came back.
        let late = await vm.checkLoginMethods(of: device) { [received] _ in
            await MainActor.run { vm.assess(devices: [device], scannedAt: start.addingTimeInterval(20)) }
            return (.unsupported, received)
        }
        #expect(late == nil)
        #expect(await SSHLoginCheck.run(ip: "93.184.216.34").outcome == .failed("Not an address on the local network"))
    }

    // Issue #4: only cleartext-credential open ports are critical.
    @Test("an open VNC port is a warning, not critical")
    func vncOpenPortIsWarning() {
        let vm = makeViewModel()
        let device = DiscoveredDevice(hostname: "mac-mini", ipAddress: "192.168.1.60", openPorts: [5900])
        vm.assess(devices: [device])
        let vnc = vm.findings.first { $0.source == .portRule && $0.title == "VNC Exposed" }
        #expect(vnc?.severity == .warning)
        #expect(vm.criticalFindings.isEmpty)
    }

    @Test("an accepted finding stops counting, stays in the report and survives a restart") func acceptedFinding() throws {
        let suite = "SecurityViewModelTests.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite)); defer { defaults.removePersistentDomain(forName: suite) }
        let database = ThreatDatabase(bundledKEVData: Fixture.bundledKEVJSON, nistMapData: Fixture.nistMapJSON, cacheStore: MockThreatCacheStore(), fetchFeed: { throw StubError() })
        func model() -> SecurityViewModel {
            SecurityViewModel(threatDatabase: database, isTunnelActive: { false }, osVersion: OperatingSystemVersion(majorVersion: 27, minorVersion: 3, patchVersion: 1), isPad: false, machine: "iPhone12,1", defaults: defaults)
        }
        var device = DiscoveredDevice(hostname: "server", ipAddress: "192.168.1.70", openPorts: [22, 23], probesSettled: true)
        let vm = model()
        vm.assess(devices: [device])
        #expect(vm.vulnerableFindings.map(\.title) == ["Telnet Exposed", "SSH Exposed"] && vm.vulnerableFindings.allSatisfy { $0.acceptKey == nil })
        device.saved = LANSaved(record: LANRecord(firstSeen: Date(), lastSeen: Date()))
        vm.assess(devices: [device])
        let ssh = try #require(vm.vulnerableFindings.last)
        vm.setAccepted(Date(), for: ssh)
        #expect(vm.vulnerableFindings.map(\.title) == ["Telnet Exposed"] && vm.acceptedFindings.map(\.title) == ["SSH Exposed"])
        #expect(vm.current(ssh)?.id == ssh.id && vm.vulnerableDeviceCount == 1)
        #expect(vm.exportText.contains("[ACCEPTED, WARNING] SSH Exposed") && vm.exportText.contains("Warning: 0"))

        let next = model()
        next.assess(devices: [device])
        #expect(next.acceptedFindings.map(\.title) == ["SSH Exposed"])
        device.saved = LANSaved(record: LANRecord(firstSeen: Date(), lastSeen: Date()))
        next.assess(devices: [device])
        #expect(next.acceptedFindings.isEmpty, "another saved device is not accepted")
        let other = try #require(device.saved?.recordID), first = try #require(ssh.acceptKey.flatMap { UUID(uuidString: String($0.prefix(36))) })
        next.followAccepted([first: other])
        #expect(next.acceptedFindings.map(\.title) == ["SSH Exposed"], "a folded record hands its acceptance on")
        next.removeAllAccepted()
        #expect(model().acceptedFindings.isEmpty && defaults.dictionary(forKey: AcceptedFindings.storageKey) == nil)
    }

    @Test("the list texts say what was looked for, and count what is new") func listTexts() {
        #expect(SecurityListText.empty(ScanCoverage(checked: 3, notProbed: 0)) == "No findings on the checked ports.")
        #expect(SecurityListText.empty(ScanCoverage(checked: 0, notProbed: 3)) == "Nothing checked")
        #expect(SecurityListText.scanned(at: nil, new: 2) == nil)
        #expect(SecurityListText.scanned(at: Date(), new: 0)?.contains("new") == false)
        #expect(SecurityListText.scanned(at: Date(), new: 2)?.hasSuffix(" · 2 new since the last scan") == true)
    }

    @Test("the list has a section per severity, worst first, then the accepted findings") func sections() throws {
        let vm = makeViewModel()
        let telnet = DiscoveredDevice(hostname: "telnet", ipAddress: "192.168.1.11", openPorts: [23, 5900], probesSettled: true)
        let vnc = DiscoveredDevice(hostname: "vnc", ipAddress: "192.168.1.12", openPorts: [5900], probesSettled: true)
        vm.assess(devices: [vnc, telnet])
        let sections = SecurityListSection.all(open: vm.openFindings, accepted: [])
        #expect(sections.map(\.title) == ["Critical", "Warnings"], "empty sections are left out")
        #expect(sections.map { $0.groups.count } == [1, 1])
        #expect(sections[1].groups[0].findings.count == 2, "one row stands for both devices")
        let accepted = SecurityListSection.all(open: [], accepted: vm.openFindings)
        #expect(accepted.map(\.title) == ["Accepted"] && accepted[0].groups.count == 2)
        #expect(FoldedSections.securityDefault == FoldedSections(titles: ["Informational", "Accepted", "Vendor advisories"]))
    }

    @Test("every checked port has a name") func portNames() {
        #expect(Set(PortScanner.serviceNames.keys) == Set(PortScanner.ports(cameraHint: false)))
    }

    @Test("every probed service port has a rule") func exposedServicePortsHaveRules() {
        let vm = makeViewModel()
        vm.assess(devices: [DiscoveredDevice(hostname: "box", ipAddress: "192.168.1.63", openPorts: PortScanner.exposedServicePorts)])
        #expect(Set(vm.findings.filter { $0.source == .portRule }.map(\.title)) == ["FTP Exposed", "NetBIOS Exposed", "SMB Exposed", "RDP Exposed", "VNC Web Interface Exposed", "VNC Exposed"])
        #expect(vm.criticalFindings.map(\.title) == ["FTP Exposed"])
    }

    @Test("an open Telnet port is critical")
    func telnetOpenPortIsCritical() {
        let vm = makeViewModel()
        let device = DiscoveredDevice(hostname: "old-switch", ipAddress: "192.168.1.61", openPorts: [23])
        vm.assess(devices: [device])
        let telnet = vm.findings.first { $0.source == .portRule && $0.title == "Telnet Exposed" }
        #expect(telnet?.severity == .critical)
    }

    @Test("an open RTSP port 554 keeps its warning text")
    func rtspOpenPortWarning() {
        let vm = makeViewModel()
        vm.assess(devices: [DiscoveredDevice(hostname: "cam", ipAddress: "192.168.1.62", openPorts: [554])])
        let rtsp = vm.findings.first { $0.source == .portRule && $0.title == "RTSP Stream Exposed" }
        #expect(rtsp?.severity == .warning)
        #expect(rtsp?.description == "Anyone on this network may be able to watch this camera or stream.")
        #expect(rtsp?.port == 554)
        #expect(rtsp?.steps == [.init(symbol: "key.fill", text: "Set a strong camera password"), .init(symbol: "video.slash.fill", text: "Turn off RTSP if you do not use it")])
    }

    @Test("an RTSP port that asks for a login says so", arguments: [("RTSP/1.0 401 Unauthorized", true), ("RTSP/1.0 200 OK", false), ("RTSP/1.0 404 401", false)])
    func rtspLoginText(status: String, asks: Bool) throws {
        let vm = makeViewModel()
        var camera = DiscoveredDevice(hostname: "cam", ipAddress: "192.168.1.62", openPorts: [554])
        camera.facts = [DeviceFact(label: DeviceFact.status, value: status, source: .portBanner, port: 554)].compactMap { $0 }
        vm.assess(devices: [camera, DiscoveredDevice(hostname: "open", ipAddress: "192.168.1.63", openPorts: [554])])
        let found = vm.findings.filter { $0.title == "RTSP Stream Exposed" }
        let rtsp = try #require(found.first { $0.deviceID == camera.id })
        #expect(rtsp.severity == .warning && rtsp.description.contains("asks for a login") == asks)
        // A page for both devices keeps the text that holds for both.
        #expect(found.count == 2 && SecurityViewModel.groupText(found) == SecurityViewModel.rtspOpenText)
        #expect(SecurityViewModel.groupText([rtsp]) == rtsp.description)
    }

    // Issue #13: a port a device only advertises is not an open port.
    @Test("a Bonjour-advertised port produces no port finding")
    func advertisedPortProducesNoPortFinding() {
        let vm = makeViewModel()
        let camera = DiscoveredDevice(
            hostname: "amcrest-camera", ipAddress: "10.10.10.87",
            bonjourServices: [BonjourService(serviceType: "_http._tcp", serviceName: "AMC060E7AF0A5BCE81", port: 80)]
        )
        vm.assess(devices: [camera])
        #expect(!vm.findings.contains { $0.source == .portRule })
        #expect(vm.findings.contains { $0.source == .bonjourRule && $0.title == "HTTP Service Advertised" })
    }

    @Test("a confirmed open port 80 produces the HTTP Service finding")
    func confirmedPortProducesPortFinding() {
        let vm = makeViewModel()
        let device = DiscoveredDevice(hostname: "web-host", ipAddress: "192.168.1.64", openPorts: [80])
        vm.assess(devices: [device])
        let http = vm.findings.first { $0.source == .portRule && $0.title == "HTTP Service" }
        #expect(http?.severity == .informational)
    }

    @Test("a _rfb._tcp advertisement is informational")
    func rfbAdvertIsInformational() {
        let vm = makeViewModel()
        let device = DiscoveredDevice(
            hostname: "mac-mini", ipAddress: "192.168.1.62",
            bonjourServices: [BonjourService(serviceType: "_rfb._tcp", serviceName: "mac-mini", port: 5900)]
        )
        vm.assess(devices: [device])
        let rfb = vm.findings.first { $0.source == .bonjourRule }
        #expect(rfb?.severity == .informational)
    }

    @Test("a device with only Bonjour advertisements is not counted vulnerable")
    func bonjourOnlyDeviceNotVulnerable() {
        let vm = makeViewModel()
        let device = DiscoveredDevice(
            hostname: "nas", ipAddress: "192.168.1.63",
            bonjourServices: [
                BonjourService(serviceType: "_telnet._tcp", serviceName: "nas", port: 23),
                BonjourService(serviceType: "_ftp._tcp", serviceName: "nas", port: 21),
                BonjourService(serviceType: "_ssh._tcp", serviceName: "nas", port: 22),
                BonjourService(serviceType: "_smb._tcp", serviceName: "nas", port: 445)
            ]
        )
        vm.assess(devices: [device])
        #expect(!vm.findings.isEmpty)
        #expect(vm.vulnerableDeviceCount == 0)
    }

    @Test("a device assessed before the threat data loads gains its vendor advisory once it arrives")
    func snapshotArrivalReassesses() async {
        let vm = makeViewModel()
        vm.assess(devices: [makeDevice(manufacturer: "ASUS")])
        #expect(!vm.findings.contains { $0.source == .vendorAdvisory })

        await vm.loadThreatDataStatus()
        #expect(vm.findings.contains { $0.source == .vendorAdvisory })
    }

    @Test("re-assessing unchanged devices keeps finding IDs and does not republish")
    func identicalAssessDoesNotRepublish() {
        let vm = makeViewModel()
        let device = makeDevice()
        vm.assess(devices: [device])
        let firstIDs = vm.findings.map(\.id)
        #expect(!firstIDs.isEmpty)

        var publishCount = 0
        let cancellable = vm.$findings.dropFirst().sink { _ in publishCount += 1 }
        vm.assess(devices: [device])
        cancellable.cancel()

        #expect(publishCount == 0)
        #expect(vm.findings.map(\.id) == firstIDs)
    }

    // MARK: - This device's iOS warning

    private let unpatched = OperatingSystemVersion(majorVersion: 27, minorVersion: 3, patchVersion: 0)

    @Test func thisPhoneAdvisoryAppearsForAnAffectedVersion() {
        let vm = makeViewModel(osVersion: unpatched)
        vm.assess(devices: [])
        #expect(vm.osAdvisory?.title == "Update to iOS 27.3.1")
        #expect(vm.findings.count == 1)
        #expect(vm.findings.first?.source == .thisPhone)
    }

    @Test func noThisPhoneAdvisoryWhenFixed() {
        let vm = makeViewModel()
        vm.assess(devices: [])
        #expect(vm.osAdvisory == nil)
        #expect(vm.findings.isEmpty)
    }

    @Test func sameFindingsShareOneGroup() {
        func finding(_ title: String) -> SecurityFinding {
            SecurityFinding(deviceID: UUID(), deviceName: "x", deviceIcon: "x", severity: .warning, title: title, description: "", recommendation: "", source: .portRule)
        }
        let groups = SecurityViewModel.groupedByTitle([finding("B"), finding("A"), finding("B")])
        #expect(groups.map(\.title) == ["B", "A"])
        #expect(groups.map(\.findings.count) == [2, 1])
    }

    @Test func aMakerAdvisoryIsNoWarning() {
        let advisory = SecurityFinding(deviceID: UUID(), deviceName: "x", deviceIcon: "x", severity: .warning, title: "Apple: known vulnerabilities",
                                       description: "", recommendation: "", source: .vendorAdvisory)
        let vm = makeViewModel()
        vm.findings = [advisory]
        #expect(vm.warningFindings.isEmpty)
        #expect(vm.advisoryFindings == [advisory])
        #expect(vm.report.text.contains("Warning: 0  |  Informational: 0  |  Vendor advisories: 1"))
        #expect(vm.report.text.contains("[VENDOR ADVISORY] Apple"))
    }

    @Test func thisPhoneFindingIsExcludedFromVulnerableDeviceCount() {
        let vm = makeViewModel(osVersion: unpatched)
        vm.assess(devices: [])
        #expect(vm.vulnerableDeviceCount == 0)
    }

    @Test func thisPhoneFindingIsNotInOnScreenSections() {
        let vm = makeViewModel(osVersion: unpatched)
        vm.assess(devices: [])
        #expect(vm.findings.contains { $0.source == .thisPhone })
        #expect(vm.onScreenFindings.isEmpty)
        #expect(vm.warningFindings.isEmpty)
        #expect(vm.vulnerableFindings.isEmpty)
        #expect(vm.findingsByDevice.isEmpty)
    }

    @Test func exportTextIncludesThisPhoneParagraph() {
        let vm = makeViewModel(osVersion: unpatched)
        vm.assess(devices: [])
        let text = vm.exportText
        #expect(text.contains("[This iPhone]"))
        #expect(text.contains("CVE-2026-114015"))
        #expect(text.contains("Total findings: 1  |  Devices with warnings: 0"))
        #expect(text.contains("Critical: 0  |  Warning: 1  |  Informational: 0"))
    }

    // MARK: coverage

    private func plain(_ ip: String, settled: Bool = true) -> DiscoveredDevice {
        DiscoveredDevice(hostname: ip, ipAddress: ip, probesSettled: settled)
    }

    private var fiveDevices: [DiscoveredDevice] {
        var refused = plain("192.168.1.5")
        refused.probeRefused = true
        return [plain("192.168.1.2"), plain("192.168.1.3"), plain("192.168.1.4"), refused, plain("192.168.1.6", settled: false)]
    }

    @Test func assessRecordsCoverage() {
        let vm = makeViewModel()
        vm.assess(devices: [])
        #expect(vm.coverage == nil)
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        vm.assess(devices: fiveDevices, scannedAt: start)
        #expect(vm.coverage == ScanCoverage(checked: 3, notProbed: 2))
        // A later pass over the same scan keeps its date.
        vm.assess(devices: fiveDevices)
        #expect(vm.scannedAt == start)
        var away = plain("10.0.5.9"), refused = plain("192.168.1.7")
        away.isOnLocalSubnet = false
        refused.probeRefused = true
        vm.assess(devices: [away, refused])
        #expect(vm.coverage == ScanCoverage(checked: 1, notProbed: 1))
    }

    @Test func exportTextSaysNoDeviceFindingsWithCheckedAndNotProbedCounts() {
        let vm = makeViewModel()
        vm.assess(devices: fiveDevices)
        #expect(vm.exportText.contains("3 devices checked; 2 devices were not probed"))
        #expect(vm.exportText.contains("No findings on the 3 devices checked."))
    }

    @Test func anEmptyListSaysWhenNothingWasChecked() {
        #expect(ScanCoverage(checked: 0, notProbed: 4).emptyTitle == "Nothing checked")
        #expect(ScanCoverage(checked: 1, notProbed: 4).emptyTitle == "No findings")
    }

    @Test func aReportOnUnprobedDevicesNeverReadsAsClean() {
        let vm = makeViewModel()
        vm.assess(devices: [plain("192.168.1.6", settled: false)])
        #expect(!vm.exportText.contains("No findings"))
        #expect(vm.exportText.contains("No devices were checked"))
    }

    @Test func cleanLineStillAppearsWithOnlyThePhoneFinding() throws {
        let vm = makeViewModel(osVersion: unpatched)
        vm.assess(devices: fiveDevices)
        let text = vm.exportText
        #expect(text.contains("No findings on the 3 devices checked."))
        #expect(text.contains("[This iPhone]"))
        vm.assess(devices: [DiscoveredDevice(hostname: "a-switch", ipAddress: "192.168.1.61", openPorts: [23], probesSettled: true)])
        #expect(!vm.exportText.contains("No findings"))
        #expect(vm.report.groups.first?.deviceName == "This iPhone")
    }

    @Test func thisPhoneFindingSurvivesAScanWithDevices() {
        let vm = makeViewModel(osVersion: unpatched)
        let device = DiscoveredDevice(hostname: "old-switch", ipAddress: "192.168.1.61", openPorts: [23])
        vm.assess(devices: [])
        let id = vm.findings.first { $0.source == .thisPhone }?.id
        vm.assess(devices: [device])
        #expect(vm.findings.contains { $0.title == "Telnet Exposed" })
        #expect(id != nil)
        #expect(vm.findings.first { $0.source == .thisPhone }?.id == id)
        #expect(vm.vulnerableDeviceCount == 1)
    }
}

/// Polls a MainActor condition until it's true or a short timeout elapses,
/// since these tests drive real `Task`s off the gate/fetch closures rather
/// than controlling a scheduler directly.
@MainActor
private func waitUntil(timeout: TimeInterval = 10.0, _ condition: () -> Bool) async throws {
    let deadline = Date().addingTimeInterval(timeout)
    while !condition() {
        if Date() > deadline {
            Issue.record("Timed out waiting for condition")
            return
        }
        try await Task.sleep(nanoseconds: 5_000_000)
    }
}
