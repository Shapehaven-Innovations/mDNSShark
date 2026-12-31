// mDNSShark/App/AppCoordinator.swift
import Foundation
import Combine
import UIKit
import WidgetSnapshot

enum AppTab: String, CaseIterable {
    case topology = "Topology"
    case devices  = "Devices"
    case security = "Security"
    case packets  = "Packets"
    case analysis = "Analysis"

    var icon: String {
        switch self {
        case .topology: return "point.3.connected.trianglepath.dotted"
        case .devices:  return "magnifyingglass"
        case .security: return "shield"
        case .packets:  return "waveform"
        case .analysis: return "chart.bar"
        }
    }
}

/// Where a link lands: a tab, or the Settings sheet.
enum AppDestination: Equatable {
    case tab(AppTab)
    case settings
}

enum SettingsRow: Hashable { case responseBodies }

/// The selected tab, the Settings sheet, and a link count for each tab.
struct TabNavigation: Equatable {
    var selected: AppTab = .topology
    var showSettings = false { didSet { if !showSettings { settingsRow = nil } } }
    /// The row Settings scrolls to when it opens.
    private(set) var settingsRow: SettingsRow?
    private var linkCounts: [AppTab: Int] = [:]

    init(selected: AppTab = .topology, showSettings: Bool = false) {
        self.selected = selected
        self.showSettings = showSettings
    }

    mutating func openSettings(at row: SettingsRow) {
        settingsRow = row
        showSettings = true
    }

    /// Once shown, so coming back from a pushed screen does not scroll again.
    mutating func settingsRowShown() { settingsRow = nil }

    /// A new value tells the tab to close its open sheets and pushed screens.
    func linkCount(_ tab: AppTab) -> Int { linkCounts[tab, default: 0] }

    /// The search Packets opens with next, set from another tab.
    private(set) var packetsSearch: String?

    /// Opens Packets on Traffic with this search. The tab it leaves keeps its screen, so the user can come back to it.
    mutating func showPackets(search: String) {
        packetsSearch = search
        show(.packets)
    }

    mutating func packetsSearchShown() { packetsSearch = nil }

    /// Opens a tab and clears only that one.
    mutating func show(_ tab: AppTab) {
        linkCounts[tab, default: 0] += 1
        selected = tab
    }

    /// Follows a link. The tab it leaves and the one it opens are both cleared, so nothing covers the target.
    /// Taps on the tab bar set `selected` directly and reset nothing.
    mutating func go(to destination: AppDestination) {
        switch destination {
        case .settings:
            guard !showSettings else { return }
            linkCounts[selected, default: 0] += 1
            showSettings = true
        case .tab(let tab):
            showSettings = false
            if tab != selected { linkCounts[selected, default: 0] += 1 }
            linkCounts[tab, default: 0] += 1
            selected = tab
        }
    }
}

@MainActor
final class AppCoordinator: ObservableObject {
    @Published var navigation = TabNavigation() {
        didSet { if navigation.selected != .devices { deepLinkRouter.cancelLink() } }
    }
    /// The first-launch note, shown on Devices until it is closed.
    @Published var showsOnboarding = false
    /// The recorded reason the last TLS session dropped; empty when there is nothing to show.
    @Published var tlsError = ""

    func readTLSError() {
        let reason = SharedSettings.tlsInterceptorLastError
        tlsError = SharedSettings.userFacingTLSDropMessage(reason) == nil ? "" : reason
    }

    /// Dismissed, or a new capture starts: the reason belongs to the capture before.
    func clearTLSError() {
        SharedSettings.tlsInterceptorLastError = ""
        tlsError = ""
    }

    let networkScanViewModel: NetworkScanViewModel
    let securityViewModel: SecurityViewModel
    let packetCaptureManager: PacketCaptureManager
    let analysisViewModel: AnalysisViewModel
    let bluetoothViewModel: BluetoothViewModel
    let lanInventory = LANInventory(store: .appSupport())

    let requestStore = RequestStore()

    let deepLinkRouter = DeepLinkRouter()
    let widgetWriter = WidgetSnapshotWriter(store: SnapshotStore.appGroup())

    private var cancellables = Set<AnyCancellable>()

    init() {
        let threatDB = ThreatDatabase.live()
        let pcm = PacketCaptureManager()
        networkScanViewModel  = NetworkScanViewModel()
        securityViewModel     = SecurityViewModel(threatDatabase: threatDB, isTunnelActive: { [weak pcm] in
            await pcm?.isTunnelActive() ?? false
        })
        packetCaptureManager  = pcm
        analysisViewModel     = AnalysisViewModel()
        bluetoothViewModel    = BluetoothViewModel(store: BLEDeviceStore.appSupport())
        wire()
        UserDefaults.standard.removeObject(forKey: "preferredColorScheme") // retired theme override
        Task { await securityViewModel.loadThreatDataStatus() }
        Task.detached(priority: .utility) { KeychainStore.migrateAccessClassIfNeeded() }
        // The Local Network check and first scan start from ContentView once the splash is gone: `NetworkScanViewModel.startLaunchGateIfNeeded`.
        packetCaptureManager.healStaleVPNConfigIfNeeded()
    }

    func widgetInput() -> WidgetSnapshotWriter.Input {
        let cidr = networkScanViewModel.networkCIDR
        return WidgetSnapshotWriter.Input(
            devices: networkScanViewModel.devices,
            status: { [securityViewModel] in securityViewModel.status(of: $0) },
            subnet: cidr == "Unknown" ? nil : cidr,
            localNetwork: networkScanViewModel.scanPermissionDecision,
            localNetworkDeniedBanner: networkScanViewModel.isLocalNetworkDenied,
            // A scan ending with the app not active (a widget run) may replace the snapshot only after a confirmed grant.
            requiresConfirmedGrant: UIApplication.shared.applicationState != .active,
            bluetooth: bluetoothViewModel.widgetUpdate(),
            newDevices: lanInventory.newDeviceBriefs(devices: networkScanViewModel.devices))
    }

    /// The header Scan is the LAN scan only; Bluetooth scans only from its own button in Devices.
    func startHeaderScan() {
        networkScanViewModel.startScan()
    }

    func open(_ url: URL) {
        if let destination = deepLinkRouter.open(url, devices: networkScanViewModel.devices, isScanning: networkScanViewModel.isScanning) {
            navigation.go(to: destination)
        }
    }

    func showPackets(with ip: String) { navigation.showPackets(search: "host:\(ip)") }
    func showPackets(port: Int) { navigation.showPackets(search: "port:\(port)") }

    /// Opens a device in Devices; the tab must be selected first, because leaving Devices drops the link.
    func showDevice(_ id: UUID) {
        navigation.show(.devices)
        deepLinkRouter.deviceLinkID = id
    }

    /// A request older than 120 s is dropped so a stale flag never starts a surprise scan.
    func consumeWidgetScanRequest() {
        Self.consumeScanRequest(from: SharedSettings.suite, now: Date(), gateSettled: networkScanViewModel.launchGateSettled) {
            networkScanViewModel.restartScan()
        }
    }

    /// Always clears the flag; an unsettled launch gate runs the first scan itself, so restarting then would skip its permission redo.
    static func consumeScanRequest(from defaults: UserDefaults, now: Date, gateSettled: Bool, restart: () -> Void) {
        if ScanRequestFlag.consume(from: defaults, now: now), gateSettled { restart() }
    }

    /// Sent after a success was counted, so ContentView can check whether to ask for a rating.
    let successNoted = PassthroughSubject<Void, Never>()

    func noteSuccess(_ kind: ReviewRequestPolicy.SuccessKind) {
        ReviewRequestPolicy().noteSuccess(kind)
        if kind.counts { successNoted.send() }
    }

    /// True when nothing the system rating alert could interrupt is running and the app is active; read right before the ask.
    func reviewQuietFlags() async -> Bool {
        let capture = packetCaptureManager
        let scan = networkScanViewModel
        // Also sees a tunnel that is still connecting or was left running by an earlier process.
        let tunnelActive = await capture.isTunnelActive()
        return ReviewRequestPolicy.isQuiet(
            scanning: scan.isScanning || scan.scanner.isScanning,
            bluetoothScanning: bluetoothViewModel.isScanning,
            readingDeviceInfo: bluetoothViewModel.peripherals.contains { $0.readState == .reading },
            tunnelActive: tunnelActive || !capture.isTunnelDisconnected,
            capturing: capture.isCapturing,
            gateInFlight: scan.launchGateInFlight,
            securityRefreshing: securityViewModel.isRefreshing,
            sceneActive: UIApplication.shared.applicationState == .active)
    }

    /// Settings, "Delete all saved devices": removes the saved LAN file; the widget snapshot keeps its counts and drops its new devices.
    @discardableResult
    func deleteAllSavedDevices() -> LANInventory.DeleteAllResult {
        let result = lanInventory.deleteAll()
        if result != .nothingDeleted { securityViewModel.removeAllAccepted() }
        return result
    }

    /// Read when a capture starts, because a changed "Include LAN traffic" applies only to the next one.
    private var captureIncludesLAN = false

    /// Called when a capture starts or ends, and when the switch in the Packets menu changes.
    func updateScanRoute(isCapturing: Bool) {
        ScanRoute.shared.set(wifiIndex: ScanRoute.wifiIndex(isCapturing: isCapturing, includesLAN: captureIncludesLAN,
                                                            leavesOutScan: ScanRoute.leavesOutScan()))
    }

    private func wire() {
        // The only writer of saved LAN devices: a finished scan, and late evidence while idle. A widget run needs a confirmed grant.
        lanInventory.connect(to: networkScanViewModel, requiresGrant: { UIApplication.shared.applicationState != .active })

        lanInventory.recordsAbsorbed
            .sink { [weak self] in self?.securityViewModel.followAccepted($0) }
            .store(in: &cancellables)

        networkScanViewModel.wifiProvider = { [weak packetCaptureManager] in
            await WiFiIdentity.current(tunnelInstalled: await packetCaptureManager?.isTunnelInstalled() ?? false)
        }

        // Received on the next turn, so both values are set when they are read.
        Publishers.Merge(lanInventory.$historyEntries.map { _ in () }, lanInventory.$bindings.map { _ in () })
            .receive(on: DispatchQueue.main)
            .sink { [weak self] in
                guard let self else { return }
                self.securityViewModel.certificateChanges = self.lanInventory.certificateChangesByRow
            }
            .store(in: &cancellables)

        networkScanViewModel.scanFinished
            .sink { [weak self] in
                guard let self else { return }
                self.widgetWriter.scanDidFinish(self.widgetInput())
                self.deepLinkRouter.scanFinished()
                self.noteSuccess(.scan(deviceCount: ReviewRequestPolicy.countedDevices(
                    self.networkScanViewModel.devices, ownAddressKeys: self.networkScanViewModel.ownAddressMatchKeys)))
            }
            .store(in: &cancellables)

        // The closure runs after the debounce, so it reads settled rows and findings, not the willSet value.
        // A threat-data refresh changes findings without changing devices, so both sources schedule the debounced rewrite.
        // Bluetooth changes are throttled to one a minute as a backstop on top of the debounce and the writer's equality check.
        WidgetSnapshotWriter.rewriteTriggers(
            devices: networkScanViewModel.$devices, findings: securityViewModel.$findings,
            bluetooth: bluetoothViewModel.widgetUpdates.throttle(for: .seconds(60), scheduler: DispatchQueue.main, latest: true))
            // History settles after the scan ends, when late answers arrive.
            .merge(with: lanInventory.$historyEntries.dropFirst().map { _ in () })
            .sink { [weak self] _ in
                self?.widgetWriter.scheduleRewrite { [weak self] in
                    guard let self, !self.networkScanViewModel.isScanning else { return nil }
                    return self.widgetInput()
                }
            }
            .store(in: &cancellables)

        // Runs inside `devices`' willSet, so the sink parameter is the new list and `networkScanViewModel.devices` is still the old one.
        networkScanViewModel.$devices
            .sink { [weak self] in
                self?.securityViewModel.assess(devices: $0, scannedAt: self?.networkScanViewModel.scanStartedAt)
                self?.deepLinkRouter.devicesChanged($0)
            }
            .store(in: &cancellables)

        networkScanViewModel.$wifiThisScan
            .sink { [weak self] in self?.securityViewModel.wifi = $0 }
            .store(in: &cancellables)

        packetCaptureManager.$packets
            .sink { [weak self] packets in
                self?.analysisViewModel.ingest(packets: packets, ownScan: ScanTrafficLedger.shared.hasProbes ? ScanTrafficLedger.shared.filter() : nil)
            }
            .store(in: &cancellables)

        // With "Include LAN traffic" on, a capture starts with a fresh scan, so its packets carry device names. A scan already
        // running is restarted onto the new route, which is set first; a capture without LAN traffic never starts a sweep.
        packetCaptureManager.$isCapturing
            .removeDuplicates()
            .dropFirst()
            .sink { [weak self] isCapturing in
                guard let self else { return }
                if isCapturing { self.captureIncludesLAN = SharedSettings.includeAllNetworksInCapture }
                // The property itself changes only after this, so the new value is passed on.
                self.updateScanRoute(isCapturing: isCapturing)
                if isCapturing, self.captureIncludesLAN { self.networkScanViewModel.restartScan() }
            }
            .store(in: &cancellables)

        // A threat-data refresh's request to cisa.gov would otherwise get
        // routed into the capture tunnel it just started (and potentially
        // MITM'd by the app's own TLSInterceptor) — cancel it best-effort
        // the moment capture connects. `performThreatDataRefresh`'s own
        // `isTunnelActive()` pre-flight check is the authoritative guard;
        // this just cuts short a refresh already in flight when capture
        // starts mid-fetch.
        packetCaptureManager.$isCapturing
            .removeDuplicates()
            .dropFirst()
            .filter { $0 }
            .sink { [weak self] _ in
                self?.securityViewModel.cancelThreatDataRefresh()
            }
            .store(in: &cancellables)
    }
}
