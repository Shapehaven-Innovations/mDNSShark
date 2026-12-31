//LocalDeviceScanner.swift

import Foundation
import Network
import os
import Darwin

/// How a swept address answered the connection check.
enum SweepAnswer: Equatable {
    case open(port: Int)
    case refused(port: Int)
    /// The connection was dropped, which proves a host but not the state of the port.
    case reset(port: Int)
}

extension SweepAnswer {
    /// Nil for an error that does not prove a host: the phone itself can report an unreachable one.
    init?(_ error: NWError, port: Int, unsatisfiedReason: NWPath.UnsatisfiedReason?) {
        if ConnectionRefusal.isRefusal(error, unsatisfiedReason: unsatisfiedReason) {
            self = .refused(port: port)
        } else if ConnectionRefusal.isReset(error, unsatisfiedReason: unsatisfiedReason) {
            self = .reset(port: port)
        } else { return nil }
    }
}

/// One sweep's outcome: every address to list, and the gateway or `.1` guess among them if it did not answer.
struct SweepResult: Equatable {
    var addresses: [String]
    var assumedGateway: String?
    /// The answer from each address that gave one; the assumed gateway has none.
    var answers: [String: SweepAnswer] = [:]
}

class LocalDeviceScanner {
    private let logger = Logger(subsystem: "com.mDNSShark", category: "LocalDeviceScanner")
    
    /// The interfaces read once at scan time; a seam so tests can supply them.
    var ownAddressesProvider: () -> LocalInterfaces.OwnAddresses = { LocalInterfaces.ownAddresses() }

    /// The default gateways the system reports; a seam so tests can supply them.
    var gatewaysProvider: () -> [String] = { GatewayMonitor.shared.ipv4 }
    /// Stands in for one address's connection check in tests.
    var probeOverride: ((String, @escaping (SweepAnswer?) -> Void) -> Void)?

    /// Addresses to sweep: the phone's /24 (.1 to .254) when the subnet is unknown or /24 or wider, else only the host addresses inside
    /// a narrower subnet (prefix 25 to 30), without its network or broadcast address. A /31 sweeps only its one peer (the address that is not
    /// `ownIPv4`) and a /32 has no peer, so it sweeps nothing.
    static func sweepTargets(ownIPv4: String, subnet: LocalInterfaces.IPv4Subnet?) -> [String] {
        if let subnet, subnet.prefixLength > 24 {
            if subnet.prefixLength == 31 {
                let own = LocalInterfaces.ipv4Value(ownIPv4)
                return [subnet.network, subnet.network + 1].filter { $0 != own }.map(dotted)
            }
            guard subnet.prefixLength <= 30 else { return [] }
            let size = UInt32(1) << UInt32(32 - subnet.prefixLength)
            return (1..<(size - 1)).map { offset in
                dotted(subnet.network + offset)
            }
        }
        let parts = ownIPv4.split(separator: ".")
        guard parts.count == 4 else { return [] }
        return (1...254).map { "\(parts[0]).\(parts[1]).\(parts[2]).\($0)" }
    }

    private static func dotted(_ value: UInt32) -> String {
        (0..<4).map { String(value >> UInt32(24 - 8 * $0) & 0xFF) }.joined(separator: ".")
    }

    /// The default gateway the system reports on this network (by subnet containment when the subnet is known, else by prefix), else the
    /// guess that the router is at x.x.x.1, which is dropped when it falls outside a known subnet.
    static func defaultGateway(prefix: String, subnet: LocalInterfaces.IPv4Subnet?, gateways: [String]) -> String? {
        if let subnet {
            if let reported = gateways.first(where: { LocalInterfaces.ipv4Value($0).map(subnet.contains) == true }) { return reported }
            let guess = "\(prefix)1"
            return LocalInterfaces.ipv4Value(guess).map(subnet.contains) == true ? guess : nil
        }
        return gateways.first { $0.hasPrefix(prefix) } ?? "\(prefix)1"
    }

    /// Scans the local /24 (or a narrower subnet) by attempting a TCP connection to each IP, then completes once on the main queue.
    /// Four seconds, because sleeping Wi-Fi devices often answer only a repeated request; at one second most quiet hosts were missed.
    func scanLocalSubnet(port: NWEndpoint.Port = NWEndpoint.Port(integerLiteral: 80), timeout: TimeInterval = 4.0,
                         completion: @escaping (SweepResult) -> Void) {
        // One interface read serves the prefix, the own address, the subnet and the gateway match.
        let own = ownAddressesProvider()
        let subnet = own.primarySubnet
        guard let ownIPv4 = NetworkScanner.preferredAddress(from: own.primary.filter { LocalInterfaces.ipv4Value($0) != nil }),
              let localPrefix = getLocalIPPrefix(for: ownIPv4) else {
            logger.error("Failed to get local IP prefix.")
            DispatchQueue.main.async { completion(SweepResult(addresses: [], assumedGateway: nil)) }
            return
        }
        let defaultGatewayIP = Self.defaultGateway(prefix: localPrefix, subnet: subnet, gateways: gatewaysProvider())
        logger.info("Default gateway detected: \(defaultGatewayIP ?? "unknown")")
        logger.info("Starting local subnet scan on prefix \(localPrefix)")
        
        let group = DispatchGroup()
        // Completions arrive on concurrent queues, so every access to results goes through this lock.
        let resultsLock = NSLock()
        var results = [String]()
        var answers = [String: SweepAnswer]()
        let tcpParameters: NWParameters = .tcp

        var targets = Self.sweepTargets(ownIPv4: ownIPv4, subnet: subnet)
        // A gateway outside the swept range is asked too, so an assumed gateway is always one that stayed silent.
        if let gateway = defaultGatewayIP, !targets.contains(gateway) { targets.append(gateway) }
        for ip in targets {

            group.enter()
            let done: (SweepAnswer?) -> Void = { answer in
                if let answer {
                    resultsLock.lock()
                    let isNew = !results.contains(ip)
                    if isNew { results.append(ip) }
                    answers[ip] = answer
                    resultsLock.unlock()
                    if isNew { self.logger.info("Local scan discovered device at IP: \(ip)") }
                }
                group.leave()
            }
            if let probeOverride {
                probeOverride(ip, done)
            } else {
                scanSingleIP(ip: ip, port: port, parameters: tcpParameters, timeout: timeout, completion: done)
            }
        }

        group.notify(queue: DispatchQueue.main) { [logger] in
            resultsLock.lock()
            var result = SweepResult(addresses: results, answers: answers)
            resultsLock.unlock()
            // A silent gateway is still listed, so it appears as the router node, but marked as assumed.
            if let gateway = defaultGatewayIP, !result.addresses.contains(gateway) {
                result.addresses.append(gateway)
                result.assumedGateway = gateway
            }
            logger.info("Local subnet scan complete. Discovered IPs: \(result.addresses)")
            completion(result)
        }
    }
    
    private func scanSingleIP(ip: String,
                              port: NWEndpoint.Port,
                              parameters: NWParameters,
                              timeout: TimeInterval,
                              completion: @escaping (SweepAnswer?) -> Void) {
        let host = NWEndpoint.Host(ip)
        // A copy, because the route can change during a sweep.
        let parameters = parameters.copy()
        let isDirect = ScanRoute.shared.apply(to: parameters)
        let connection = NWConnection(host: host, port: port, using: parameters)
        
        let lock = NSLock()
        var didComplete = false
        func safeComplete(_ answer: SweepAnswer?) {
            lock.lock()
            defer { lock.unlock() }
            if !didComplete {
                didComplete = true
                completion(answer)
            }
        }
        
        let probe = ScanTrafficLedger.shared.record(ip: ip, port: Int(port.rawValue), isDirect: isDirect)
        connection.stateUpdateHandler = { [weak self] state in
            ScanTrafficLedger.shared.setLocalPort(connection.localPort, of: probe)
            guard let self = self else { return }
            self.logger.info("NWConnection for \(ip) state: \(String(describing: state))")
            switch state {
            case .ready:
                self.logger.debug("Connection ready to \(ip)")
                connection.cancel()
                safeComplete(.open(port: Int(port.rawValue)))
            case .failed(let error):
                self.logger.debug("Connection failed to \(ip): \(error.localizedDescription)")
                let answer = SweepAnswer(error, port: Int(port.rawValue), unsatisfiedReason: connection.currentPath?.unsatisfiedReason)
                connection.cancel()
                safeComplete(answer)
            case .waiting(let error):
                // A LAN refusal arrives here (see PortScanner); any other wait is left to the timeout.
                guard let answer = SweepAnswer(error, port: Int(port.rawValue), unsatisfiedReason: connection.currentPath?.unsatisfiedReason) else { break }
                connection.cancel()
                safeComplete(answer)
            default:
                break
            }
        }
        
        connection.start(queue: DispatchQueue.global())
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
            connection.cancel()
            safeComplete(nil)
        }
    }
    
    /// The IPv4 address of this device's Wi-Fi interface, chosen by interface type rather than by name (see LocalInterfaces).
    func getWiFiAddress() -> String? {
        LocalInterfaces.primaryIPv4Address()
    }
    
    func getLocalIPPrefix() -> String? {
        if let wifiAddress = getWiFiAddress() {
            return getLocalIPPrefix(for: wifiAddress)
        }
        return nil
    }
    
    func getLocalIPPrefix(for ip: String) -> String? {
        let parts = ip.split(separator: ".")
        if parts.count == 4 {
            return "\(parts[0]).\(parts[1]).\(parts[2])."
        }
        return nil
    }
}

