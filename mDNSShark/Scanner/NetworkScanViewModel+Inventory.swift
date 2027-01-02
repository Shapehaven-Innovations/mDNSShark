// mDNSShark/Scanner/NetworkScanViewModel+Inventory.swift
import Foundation
import DeviceFingerprint

/// What one scan heard, reduced to what the saved inventory may be told.
struct LANScanInput: Equatable {
    var observations: [LANObservation]
    var network: LANNetwork?
    /// True when the ARP table hides MACs this scan, so no ARP MAC or gateway MAC was offered.
    var macsHidden: Bool
    var wifi: WiFiNetwork?
    /// A shortened scan, such as one from the widget, which may have missed devices.
    var isShort = false
}

extension NetworkScanViewModel {
    /// Observations and the network key from THIS scan's evidence only, nil before any scan has started.
    /// Remembered names, carried probe results and the previous scan's held rows never reach it.
    func lanScanInput() -> LANScanInput? {
        guard let seenAt = scanStartedAt, let planned else { return nil }
        let (raw, plan) = planned
        let ownNow = ownAddressesProvider()
        let own = currentOwnAddresses()
        let (network, hidden) = lanNetwork(raw: raw, own: own, ownNow: ownNow)
        let entries = arpEntries()
        let ownKeys = Set(own.all.map(LocalInterfaces.addressMatchKey))

        var rowsByIP: [String: [NetworkScanner.Device]] = [:]
        for (device, ip) in zip(raw, plan.effectiveIPByRow) {
            if let ip { rowsByIP[ip, default: []].append(device) }
        }
        var observations: [LANObservation] = []
        for ip in rowsByIP.keys.sorted() {
            guard let rows = rowsByIP[ip], let row = devices.first(where: { $0.ipAddress == ip }) else { continue }
            let group = plan.addressesByEffectiveIP[ip] ?? [ip]
            observations.append(lanObservation(row: row, rows: rows, group: group, hostName: plan.hostNamesByIP[ip]?.first,
                                               entries: entries, hidden: hidden, seenAt: seenAt,
                                               isOwnPhone: !ownKeys.isDisjoint(with: group.map(LocalInterfaces.addressMatchKey))))
        }
        return LANScanInput(observations: observations, network: network, macsHidden: hidden, wifi: wifiThisScan, isShort: isShortScan)
    }

    private func lanObservation(row: DiscoveredDevice, rows: [NetworkScanner.Device], group: Set<String>, hostName: String?,
                                entries: [ARPTableEntry], hidden: Bool, seenAt: Date, isOwnPhone: Bool) -> LANObservation {
        // A host-less row adopted onto a host (its address differs from the row's) does not lend its sweep address's probe results.
        let ownRows = rows.filter { $0.hostKey != nil || $0.resolvedIPAddress == row.ipAddress }
        let ownAddresses = Set(ownRows.flatMap { $0.resolvedAddresses.union([$0.resolvedIPAddress].compactMap { $0 }) })
        let enrichments = ownAddresses.sorted().flatMap { address in (rawEnrichmentsByIP[address] ?? []).map { (address, $0) } }

        let answeredTCPOrSSDP = rows.contains { $0.sweepAnswer != nil || $0.isHeardSSDP }
            || enrichments.contains { !$0.1.openPorts.isEmpty }
        // A device listed for its ARP answer counts as heard by that answer, so the history can tell when it is gone.
        let listedByARP = rows.contains(where: \.answeredARP)
        func answeredARP(_ entry: ARPTableEntry) -> Bool {
            entry.isFresh(since: seenAt, maxAge: arpMaxAgeSeconds) || (listedByARP && entry.provesReply(since: seenAt, maxAge: arpMaxAgeSeconds))
        }
        func fresh(_ entry: ARPTableEntry) -> Bool {
            // Devices behind a repeater can show its MAC, which must not tie this one to another's record.
            let isShared = listedByARP && entries.contains { $0.macAddress != nil && $0.macAddress == entry.macAddress && !row.addresses.contains($0.ipAddress) }
            return (answeredARP(entry) && !isShared) || answeredTCPOrSSDP
        }
        var macs = rows.compactMap { $0.txtRecords?["mac"] }
        for (address, e) in enrichments {
            guard let mac = e.mac else { continue }
            if e.source != .arpTableLookup {
                macs.append(mac)
            } else if !hidden, let entry = entries.first(where: { $0.ipAddress == address }),
                      entry.macAddress.flatMap(LANMatcher.normalizeMAC) == LANMatcher.normalizeMAC(mac), fresh(entry) {
                macs.append(mac)
            }
        }

        // An assumed gateway row heard nothing, so it needs a MAC or an open port to count.
        let heard = rows.filter { !$0.isAssumed }
        let answered: Bool
        if heard.isEmpty {
            answered = !macs.isEmpty || enrichments.contains { !$0.1.openPorts.isEmpty }
        } else {
            answered = heard.contains { ($0.serviceType.hasPrefix("_") && $0.resolvedIPAddress != nil) || $0.isHeardSSDP || $0.sweepAnswer != nil }
                || enrichments.contains { $0.1.source != .arpTableLookup && $0.1.source != .ttlGuess || !$0.1.openPorts.isEmpty }
                || group.contains { address in entries.first { $0.ipAddress == address }.map(answeredARP) == true }
        }

        let hostNames = ([hostName] + rows.map(\.hostName)).compactMap { $0 }
        // Only a name this scan gave (host, advertisement, UPnP fetched now): never a remembered one, and never the address itself.
        let advertised = rows.filter { $0.serviceType.hasPrefix("_") }.map(\.identifier)
            .min { ($0.contains("@") ? 1 : 0, $0) < ($1.contains("@") ? 1 : 0, $1) }
        let name = [hostName, advertised, freshUPnPName(forAddresses: group), freshNetBIOSName(forAddresses: group),
                    freshRouterName(forAddresses: group)].compactMap { $0 }.first { $0 != row.ipAddress }
        let probed = probeSnapshot(rows: ownRows, addresses: ownAddresses, enrichments: enrichments.map(\.1))
        var sent = LANLastObserved()
        if let check = loginCheckToSave(row.id) { (sent.loginFacts, sent.loginCheckedAt) = (DeviceFact.forSaving(check.facts, notKept: [:]), check.date) }
        if probed != nil {
            let earlier = earlierFacts(forAddresses: group), found = enrichments.flatMap(\.1.openPorts) + row.sweepOpenPorts
            sent.facts = DeviceFact.forSaving(row.facts.filter { $0.origin != SSHLoginMethods.Received.factOrigin && !earlier.contains($0) }, notKept: row.notKept)
            (sent.system, sent.model, sent.openPorts, sent.checkedAt) = (row.displayInferredOS, row.model, Set(found).sorted(), seenAt)
        }
        return LANObservation(rowID: row.id, name: name, ip: row.ipAddress, ipv4s: group.filter { !$0.contains(":") }.sorted(),
                              macs: macs, hostNames: hostNames, manufacturer: row.manufacturer, type: row.deviceType.rawValue,
                              settled: group.contains { settledIPsThisScan.contains($0) }, answered: answered, seenAt: seenAt,
                              isOwnPhone: isOwnPhone, isGateway: row.isDefaultGateway == true,
                              probed: probed, sent: sent)
    }

    /// Nil unless a probe set ran on one of `addresses` this scan; carried results and skipped devices never count.
    private func probeSnapshot(rows: [NetworkScanner.Device], addresses: Set<String>, enrichments: [DeviceEnrichment]) -> LANProbeSnapshot? {
        let probed = addresses.compactMap { portStatesByIP[$0] }
        guard !probed.isEmpty else { return nil }
        var open = Set(enrichments.flatMap(\.openPorts)), refused = Set(probed.flatMap(\.refused))
        for answer in rows.compactMap(\.sweepAnswer) {
            switch answer {
            case .open(let port): open.insert(port)
            case .refused(let port): refused.insert(port)
            case .reset: break
            }
        }
        // A sleeping iPhone closes this port, so it would read as a port change in every other scan.
        open.remove(PortScanner.appleSyncPort)
        refused.remove(PortScanner.appleSyncPort)
        var certificates: [Int: LANCertificate] = [:]
        for e in enrichments {
            let kept = e.certificatesByPort.mapValues { LANCertificate(sha256: $0.sha256, subject: $0.subjectCN, issuer: $0.issuerCN) }
            certificates.merge(kept) { first, _ in first }
        }
        return LANProbeSnapshot(open: open.sorted(), refused: refused.subtracting(open).sorted(),
                                timedOut: Set(probed.flatMap(\.timedOut)).subtracting([PortScanner.appleSyncPort]).subtracting(open).subtracting(refused).sorted(), certificates: certificates)
    }

    /// Decided once per scan from the gateway lookup: hidden, or an empty table with no resolved MAC. Without a gateway it stays undecided.
    private func arpHidden(gateway: String?) -> Bool {
        if let cache = arpHiddenCache, cache.generation == scanGeneration { return cache.hidden }
        guard let gateway else { return false }
        let lookup = arpLookup(gateway)
        let hidden = lookup == .hidden || (lookup.mac == nil && arpEntries().isEmpty)
        arpHiddenCache = (scanGeneration, hidden)
        return hidden
    }

    /// The primary subnet (nil when none, or when it changed during the scan), the system gateway's MAC through the ARP seam
    /// and the router's root-device UDNs. The second value is true when the gateway lookup says MACs are hidden.
    private func lanNetwork(raw: [NetworkScanner.Device], own: LocalInterfaces.OwnAddresses,
                            ownNow: LocalInterfaces.OwnAddresses) -> (LANNetwork?, Bool) {
        guard let subnet = own.primarySubnet, ownNow.primarySubnet == subnet else { return (nil, false) }
        let gateway = ownNow.gatewaysIPv4.first { LocalInterfaces.ipv4Value($0).map(subnet.contains) == true }
        let hidden = arpHidden(gateway: gateway)
        let lookup = gateway.map(arpLookup)
        let mac = hidden ? nil : lookup?.mac.flatMap(LANMatcher.normalizeMAC)
        var udns: [String] = []
        if let gateway {
            // Any device can name the gateway's address in its LOCATION, so only what the gateway sent or serves counts.
            udns = Array(Set(DeviceEnrichmentCoordinator.rootUDNs(rawEnrichmentsByIP[gateway] ?? []))).sorted()
            for row in raw where row.isHeardSSDP && row.resolvedIPAddress == gateway {
                guard let usn = row.usn, usn.lowercased().hasSuffix("::upnp:rootdevice"),
                      let udn = usn.components(separatedBy: "::").first, !udn.isEmpty, !udns.contains(udn) else { continue }
                udns.append(udn)
            }
        }
        return (LANNetwork(subnet: subnet.cidr, gatewayMAC: mac, gatewayUDNs: udns.sorted()), hidden)
    }
}
