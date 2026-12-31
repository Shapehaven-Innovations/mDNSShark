// mDNSShark/Topology/TopologyView.swift
import SwiftUI

struct TopologyView: View {
    @EnvironmentObject var scanVM: NetworkScanViewModel
    @EnvironmentObject var securityVM: SecurityViewModel
    @EnvironmentObject var lanInventory: LANInventory
    // Only the id, not a DiscoveredDevice snapshot: `DiscoveredDevice` is a
    // struct, so a stored value here would freeze mac/manufacturer/
    // inferredOS at whatever they were at tap time. Re-deriving the live
    // device by id in `navigationDestination`'s closure below means an
    // already-open detail view keeps reflecting enrichment as it streams
    // in, instead of getting stuck on "Unknown" if tapped before it lands.
    @State private var selectedDeviceID: UUID? = nil
    @State private var listHeight: CGFloat = 0
    @State private var navigateToDetail = false
    // Fallback while a rescan has not re-found the tapped device, so the pushed screen never goes blank.
    @State private var selectedDevice: DiscoveredDevice? = nil
    @State private var typeFilter: DeviceType?
    @State private var showingPicker = false
    @State private var showingServices = false
    @State private var showingNetworks = false
    @AppStorage(TopologyPins.storageKey) private var pinsRaw: String = ""

    /// The type filter runs over every device before any is left out, so changing it can move the nodes to new slots.
    private var selection: TopologySelection {
        let findings = securityVM.findings
        let pins = TopologyPins(raw: pinsRaw), network = lanInventory.network(forCIDR: scanVM.networkCIDR)
        return TopologySelection(sorted: prioritySorted(scanVM.devices, findings: findings), isPinned: {
            pins.contains(recordID: lanInventory.recordID(forRow: $0.id), ip: $0.ipAddress, network: network)
        }, matches: {
            typeFilter == nil || $0.shownType == typeFilter
        })
    }

    // Unit-circle positions: gateway at .zero, others at (cos θ, sin θ).
    // Actual pixel radius is applied at render time inside GeometryReader.
    private func nodes(of selection: TopologySelection) -> [TopologyNode] {
        let findings = securityVM.findings
        guard let hub = selection.hub else { return [] }
        var result = [TopologyNode(device: enriched(hub, findings), position: .zero)]
        // One slot is held back for the services node so it never overlaps a device.
        let slots = selection.others.count + (scanVM.unattachedServices.isEmpty ? 0 : 1)
        for (i, d) in selection.others.enumerated() {
            result.append(TopologyNode(device: enriched(d, findings), position: unitPosition(index: i, of: slots)))
        }
        return result
    }

    /// The hub is the gateway if shown, else the first device not known to be off-network, else the first device. The rest keep their order
    /// with off-network devices last, so they cluster on the final arc of the ring.
    static func layout(_ devices: [DiscoveredDevice]) -> (hub: DiscoveredDevice?, others: [DiscoveredDevice]) {
        let hub = devices.first { $0.isGateway && $0.isOnLocalSubnet != false } ?? devices.first { $0.isOnLocalSubnet != false }
            ?? devices.first { $0.isGateway } ?? devices.first
        let rest = devices.filter { $0.id != hub?.id }
        return (hub, rest.filter { $0.isOnLocalSubnet != false } + rest.filter { $0.isOnLocalSubnet == false })
    }

    /// Eleven nodes fit the ring at full size; pins can add more, which are drawn smaller. One or two have nothing beside them, so they are larger.
    static func nodeScale(count: Int) -> CGFloat { count <= 2 ? 1.4 : min(1, max(0.5, 11 / CGFloat(count))) }

    /// The least height the nodes need; the map grows from there to fill the screen.
    static func minCanvasHeight(nodes: Int) -> CGFloat { nodes <= 1 ? 160 : nodes <= 4 ? 400 : 470 }

    /// The widest ring and labels where no label reaches the box of the next node or leaves the canvas.
    /// An odd ring reaches less far down than up, so the hub moves down and the ring grows to fill the height.
    static func ring(count: Int, in size: CGSize) -> (radius: CGSize, labelWidth: CGFloat, hubY: CGFloat) {
        let scale = nodeScale(count: count), clear = 22 * scale
        let lowest = count <= 0 || count % 2 == 0 ? 1 : max(0, cos(.pi / CGFloat(max(1, count))))
        // A node is about 74 points high.
        let height = max(0, (size.height - 74 * scale) / (1 + lowest)), hubY = size.height / 2 + height * (1 - lowest) / 2
        // Up to two nodes stand above and below the hub, so nothing is beside a label.
        if count <= 2 { return (CGSize(width: 0, height: height), min(size.width, 160 * scale), hubY) }
        // How far apart the top two nodes are across, as a share of the radius.
        let step = count > 4 ? sin(2 * .pi / CGFloat(count)) : 1
        let widest = (size.width / 2 + clear) / (1 + step)
        let label = max(0, min(110 * scale, 2 * (step * widest - clear)))
        return (CGSize(width: max(0, (size.width - label) / 2), height: height), label, hubY)
    }

    private func unitPosition(index: Int, of total: Int) -> CGPoint {
        let a = 2 * Double.pi / Double(total) * Double(index) - Double.pi / 2
        return CGPoint(x: cos(a), y: sin(a))
    }

    /// Where the services node sits: the last ring slot, or the centre when no device exists.
    private func servicesPosition(nodes: [TopologyNode]) -> CGPoint? {
        guard !scanVM.unattachedServices.isEmpty else { return nil }
        if nodes.isEmpty { return .zero }
        return unitPosition(index: nodes.count - 1, of: nodes.count)
    }

    var body: some View {
        // Evaluate once per render pass - avoids triple-computation and cross-call drift
        let selection = self.selection
        let nodes = self.nodes(of: selection)
        let servicesPos = servicesPosition(nodes: nodes)
        let services = scanVM.unattachedServices
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    TabBannerCards(tab: .topology)
                    if scanVM.devices.isEmpty && services.isEmpty {
                        ScanEmptyState(symbol: "point.3.connected.trianglepath.dotted", title: "No devices yet",
                                       text: ScanEmptyState.scanForDevices, listHeight: listHeight)
                    } else {
                        CardView {
                            VStack(alignment: .leading, spacing: 0) {
                                // Title - never covered by nodes
                                AdaptiveRow(spacing: 8) {
                                    Label { Text("Network Topology") } icon: { WifiGlyph().frame(width: 20, height: 20) }
                                        .font(.headline)
                                    Spacer(minLength: 0)
                                    HStack(spacing: 8) {
                                        Button { showingNetworks = true } label: {
                                            Image(systemName: "info.circle")
                                                .font(.title3)
                                                .foregroundColor(AppColors.info)
                                                .tapTarget()
                                        }
                                        .buttonStyle(.plain)
                                        .accessibilityLabel("Networks")
                                        .accessibilityHint("Shows this phone's networks and the devices outside them")
                                        Button { showingPicker = true } label: {
                                            Image(systemName: "pin.circle")
                                                .font(.title3)
                                                .foregroundColor(AppColors.info)
                                                .tapTarget()
                                        }
                                        .buttonStyle(.plain)
                                        .accessibilityLabel("Pin devices")
                                    }
                                }
                                .padding(.bottom, 10)

                                if !scanVM.devices.isEmpty { countLine(selection).padding(.bottom, 10) }

                                // Canvas - nodes are strictly within this frame
                                GeometryReader { geo in
                                    let count  = nodes.count - 1 + (services.isEmpty || nodes.isEmpty ? 0 : 1)
                                    let scale  = Self.nodeScale(count: count)
                                    let (radius, labelWidth, hubY) = Self.ring(count: count, in: geo.size)
                                    let center = CGPoint(x: geo.size.width / 2, y: hubY)
                                    let pixelPos: (CGPoint) -> CGPoint = { unit in
                                        CGPoint(x: center.x + unit.x * radius.width, y: center.y + unit.y * radius.height)
                                    }

                                    ZStack {
                                        Canvas { ctx, _ in
                                            // Off-network devices get a lighter dotted line; the rest keep the dashed one.
                                            var targets: [(point: CGPoint, offNetwork: Bool)] = nodes.dropFirst()
                                                .map { ($0.position, $0.device.isOnLocalSubnet == false) }
                                            if let servicesPos, !nodes.isEmpty { targets.append((servicesPos, false)) }
                                            for target in targets {
                                                let nPos = pixelPos(target.point)
                                                var path = Path()
                                                path.move(to: center)
                                                path.addLine(to: nPos)
                                                ctx.stroke(path, with: .color(.secondary.opacity(target.offNetwork ? 0.25 : 0.4)),
                                                           style: target.offNetwork ? StrokeStyle(lineWidth: 1, lineCap: .round, dash: [1, 5])
                                                                                    : StrokeStyle(lineWidth: 1.5, dash: [6, 4]))
                                            }
                                        }

                                        ForEach(nodes) { node in
                                            TopologyNodeView(node: node, labelWidth: labelWidth / scale)
                                                .transition(.opacity)
                                                // Grown before scaling, so the drawn target is still 44 points.
                                                .frame(minWidth: 44 / scale, minHeight: 44 / scale)
                                                .contentShape(Rectangle())
                                                .scaleEffect(scale)
                                                .position(pixelPos(node.position))
                                                .onTapGesture {
                                                    selectedDeviceID = node.device.id
                                                    selectedDevice = node.device
                                                    navigateToDetail = true
                                                }
                                                .accessibilityAddTraits(.isButton)
                                        }

                                        if let servicesPos {
                                            ServicesGroupNodeView(count: services.count, labelWidth: labelWidth / scale)
                                                .frame(minWidth: 44 / scale, minHeight: 44 / scale)
                                                .contentShape(Rectangle())
                                                .scaleEffect(scale)
                                                .position(pixelPos(servicesPos))
                                                .onTapGesture { showingServices = true }
                                                .accessibilityAddTraits(.isButton)
                                        }
                                    }
                                    // Nodes glide to their new slots when devices join or leave, instead of jumping.
                                    .animation(.snappy(duration: 0.3), value: nodes.map(\.id))
                                }
                                .frame(minHeight: Self.minCanvasHeight(nodes: nodes.count + (services.isEmpty ? 0 : 1)))
                                // The map is a fixed drawing; larger text would cover other nodes. Devices has the same facts at full size.
                                .dynamicTypeSize(...DynamicTypeSize.xLarge)

                                // Legend - never covered by nodes
                                FlowLayout(spacing: 14) {
                                    ForEach(Self.legend(for: nodes), id: \.self) { legendDot($0.color, $0.label) }
                                }
                                .font(.caption)
                                .padding(.top, 10)
                            }
                        }
                        .sheet(isPresented: $showingPicker) {
                            DevicePickerSheet(
                                pinsRaw: $pinsRaw,
                                allDevices: scanVM.devices,
                                findings: securityVM.findings
                            )
                        }
                        .padding(.horizontal)
                    }
                }
                .padding(.vertical, 8)
                // The map takes the height the rest of the screen leaves.
                .frame(minHeight: listHeight, alignment: .top)
            }
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { listHeight = $0 }
            .background(Color(.systemGroupedBackground))
            .titleRow(.topology)
            .onLinkArrival {
                showingPicker = false
                showingNetworks = false
                showingServices = false
            }
            .sheet(isPresented: $showingNetworks) {
                NetworksSheet()
            }
            .sheet(isPresented: $showingServices) {
                NavigationStack {
                    List { UnattachedServicesSection(services: scanVM.unattachedServices) }
                        .boxList()
                        .navigationTitle("Services")
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { showingServices = false } } }
                }
            }
            // Keeps the pushed screen's fallback at the last live row, not the tap-time one, if a rescan has not re-found the device.
            .onChange(of: scanVM.devices) { _, devices in
                if let id = selectedDeviceID, let live = devices.first(where: { $0.id == id }) { selectedDevice = live }
            }
            .navigationDestination(isPresented: $navigateToDetail) {
                // The device is held in state, not looked up from `nodes`, so a filter change or a rescan cannot blank the pushed screen;
                // DeviceDetailView re-reads its live row and findings itself.
                if let selectedDevice { DeviceDetailView(device: selectedDevice) }
            }
        }
    }

    // MARK: - Count and type menu

    /// "11 of 44 devices" and the type menu.
    private func countLine(_ selection: TopologySelection) -> some View {
        AdaptiveRow(spacing: 8) {
            Text(selection.countText).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
            Menu {
                Picker("Device type", selection: $typeFilter) {
                    Text("All types (\(scanVM.devices.count))").tag(DeviceType?.none)
                    ForEach(Self.typeMenu(devices: scanVM.devices, chosen: typeFilter), id: \.type) {
                        Text("\($0.type.label) (\($0.count))").tag(DeviceType?.some($0.type))
                    }
                }
            } label: {
                MenuValueLabel(text: typeFilter?.label ?? "All types")
            }
            .accessibilityLabel("Device type")
            .accessibilityValue(typeFilter?.label ?? "All types")
        }
        .font(.body)
        .dynamicTypeSize(...DynamicTypeSize.accessibility1)
    }

    /// The types present with their device counts, most devices first. The chosen type stays listed when a rescan finds none of it.
    static func typeMenu(devices: [DiscoveredDevice], chosen: DeviceType?) -> [(type: DeviceType, count: Int)] {
        let counts = Dictionary(grouping: devices, by: \.shownType).mapValues(\.count)
        return DeviceType.allCases.filter { $0 != .unknown && (counts[$0] != nil || $0 == chosen) }
            .map { (type: $0, count: counts[$0] ?? 0) }
            .sorted { $0.count > $1.count }
    }

    /// The legend names only the colours that are on the map.
    static func legend(for nodes: [TopologyNode]) -> [SecurityStatus] {
        let drawn = Set(nodes.map(\.securityStatus))
        return SecurityStatus.allCases.filter(drawn.contains)
    }

    // MARK: - Helpers

    private func prioritySorted(_ devices: [DiscoveredDevice], findings: [SecurityFinding]) -> [DiscoveredDevice] {
        func rank(_ d: DiscoveredDevice) -> Int {
            if d.isGateway { return 0 }
            let worst = findings.filter { $0.deviceID == d.id }.worstDeviceSeverity
            if worst == .critical { return 1 }
            if worst == .warning  { return 2 }
            switch d.shownType {
            case .phone, .tablet, .watch, .apple: return 3
            case .tv:       return 4
            case .printer:  return 5
            case .camera:   return 6
            case .computer, .audio, .smartHome, .nas, .paymentTerminal: return 6
            default:        return 7
            }
        }
        return devices.sorted { a, b in
            let ra = rank(a), rb = rank(b)
            return ra != rb ? ra < rb : NetworkScanner.isAddressOrdered(a.ipAddress, before: b.ipAddress)
        }
    }

    private func enriched(_ d: DiscoveredDevice, _ findings: [SecurityFinding]) -> DiscoveredDevice {
        var copy = d
        copy.securityFindings = findings.filter { $0.deviceID == d.id }
        return copy
    }

    private func legendDot(_ color: Color, _ label: String) -> some View {
        HStack(spacing: 4) {
            Circle().fill(color).frame(width: 8, height: 8)
            Text(label).foregroundColor(.secondary)
        }
    }
}
