// mDNSShark/Discovery/TCPConnectMark.swift
import Foundation
import Network

/// Tells when TCP connected on a connection that also needs a TLS handshake: it sits between the two, and Network starts it
/// once TCP is up. It passes every byte on unread.
final class TCPConnectMark: NWProtocolFramerImplementation {
    private final class Handler: @unchecked Sendable {
        let call: @Sendable () -> Void
        init(_ call: @escaping @Sendable () -> Void) { self.call = call }
    }

    static let label = "TCPConnectMark"
    private static let definition = NWProtocolFramer.Definition(implementation: TCPConnectMark.self)
    private static let key = "connected"

    /// Calls `connected` once, on a queue of the connection.
    static func add(to parameters: NWParameters, connected: @escaping @Sendable () -> Void) {
        let options = NWProtocolFramer.Options(definition: definition)
        options[key] = Handler(connected)
        // The last protocol in the list is the one right above TCP.
        parameters.defaultProtocolStack.applicationProtocols.append(options)
    }

    init(framer: NWProtocolFramer.Instance) {}

    func start(framer: NWProtocolFramer.Instance) -> NWProtocolFramer.StartResult {
        (framer.options[Self.key] as? Handler)?.call()
        framer.passThroughInput()
        framer.passThroughOutput()
        return .ready
    }

    func handleInput(framer: NWProtocolFramer.Instance) -> Int { 0 }
    func handleOutput(framer: NWProtocolFramer.Instance, message: NWProtocolFramer.Message, messageLength: Int, isComplete: Bool) {}
    func wakeup(framer: NWProtocolFramer.Instance) {}
    func stop(framer: NWProtocolFramer.Instance) -> Bool { true }
    func cleanup(framer: NWProtocolFramer.Instance) {}
}
