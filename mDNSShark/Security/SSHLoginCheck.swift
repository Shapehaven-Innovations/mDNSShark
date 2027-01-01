// mDNSShark/Security/SSHLoginCheck.swift
import DeviceFingerprint
import Foundation
import Network

/// Runs `SSHLoginMethods` over one connection. Only a tap starts it, never a scan.
enum SSHLoginCheck {
    typealias Answer = (outcome: SSHLoginMethods.Outcome, received: SSHLoginMethods.Received)

    static func run(ip: String, port: Int = 22, timeout: TimeInterval = 10) async -> Answer {
        guard SSDPDescriptionFetcher.isLANLocalAddress(ip), let number = UInt16(exactly: port), let endpoint = NWEndpoint.Port(rawValue: number) else {
            return (.failed("Not an address on the local network"), .init())
        }
        let parameters = NWParameters.tcp
        let probe = ScanTrafficLedger.shared.record(ip: ip, port: port, isDirect: ScanRoute.shared.apply(to: parameters))
        return await withCheckedContinuation { continuation in
            Attempt(NWConnection(host: NWEndpoint.Host(ip), port: endpoint, using: parameters), probe: probe) { continuation.resume(returning: $0) }.start(timeout: timeout)
        }
    }

    /// Everything runs on its own serial queue, so the outcome is reported once.
    private final class Attempt: @unchecked Sendable {
        private let queue = DispatchQueue(label: "SSHLoginCheck")
        private let connection: NWConnection
        private let probe: Int?
        private var session = SSHLoginMethods()
        private var report: ((Answer) -> Void)?

        init(_ connection: NWConnection, probe: Int?, report: @escaping (Answer) -> Void) {
            self.connection = connection
            self.probe = probe
            self.report = report
        }

        func start(timeout: TimeInterval) {
            connection.stateUpdateHandler = { [self] state in
                ScanTrafficLedger.shared.setLocalPort(connection.localPort, of: probe)
                switch state {
                case .ready: read()
                case .failed, .waiting: finish(.failed("Port 22 did not accept a connection"))
                default: break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) { [self] in finish(.failed("No answer in time")) }
        }

        private func read() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 8_192) { [self] data, _, isComplete, error in
                let (reply, outcome) = session.receive(data ?? Data())
                if !reply.isEmpty { connection.send(content: reply, completion: .contentProcessed { _ in }) }
                if let outcome { finish(outcome) } else if isComplete || error != nil { finish(.failed("The server ended the connection")) } else { read() }
            }
        }

        private func finish(_ outcome: SSHLoginMethods.Outcome) {
            guard let report else { return }
            self.report = nil
            connection.stateUpdateHandler = nil
            connection.cancel()
            report((outcome, session.received))
        }
    }
}

extension SSHLoginMethods.Received {
    /// Marks what a tap received, apart from what a scan did.
    static let factOrigin = "login check"

    /// The values as facts of the port that was asked.
    func facts(port: Int = 22) -> [DeviceFact] {
        func fact(_ label: String, _ value: String?, isDeviceLabel: Bool = false) -> DeviceFact? {
            DeviceFact(label: label, value: value, source: .portBanner, port: port, origin: Self.factOrigin, part: isDeviceLabel ? .header : .other, isDeviceLabel: isDeviceLabel)
        }
        let named = [fact("Host key", hostKeySHA256.map { "\(hostKeyType.map { "\($0) " } ?? "")SHA256:\($0)" }), fact("Login banner", banner), fact("Disconnect", disconnect),
                     fact("Partial success", partialSuccess ? "yes" : nil)]
        return (named + extensions.sorted { $0.key < $1.key }.map { fact($0.key, $0.value.isEmpty ? "(empty)" : $0.value, isDeviceLabel: true) }).compactMap { $0 }
    }
}

extension SSHLoginMethods.Outcome {
    var isAnswer: Bool {
        switch self {
        case .methods, .noneAccepted: return true
        case .unsupported, .failed: return false
        }
    }

    var text: String {
        switch self {
        case .methods(let names): return names.joined(separator: ", ")
        case .noneAccepted: return "None needed: it lets a user in without authentication"
        case .unsupported: return "Not known: no algorithm in common with this app"
        case .failed(let reason): return "Not known: \(reason)"
        }
    }
}
