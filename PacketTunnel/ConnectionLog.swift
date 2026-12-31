// PacketTunnel/ConnectionLog.swift
// Shared into the mDNSShark target (pbxproj exception set) so ConnectionLogTests can reach it.
import Foundation

/// Writes connections.log, one JSON object per line. Used on one queue only.
final class ConnectionLog {
    private struct Attempt: Hashable {
        let kind: ConnectionEvent.Kind
        let address: String
        let port: UInt16, devicePort: UInt16
    }

    /// An app repeats its SYN for about this long, and each repeat can be a new connection for the relay.
    static let repeatWindow: TimeInterval = 120

    private var handle: FileHandle?
    private var lastFailure: [Attempt: Date] = [:]

    /// Empties the file, so it never belongs to an older capture.
    init(_ url: URL) {
        if CaptureFileProtection.create(at: url) {
            handle = try? FileHandle(forWritingTo: url)
        } else {
            try? FileManager.default.removeItem(at: url)
        }
    }

    /// False for a repeat of a failure that is already in the file.
    func isNew(_ event: ConnectionEvent) -> Bool {
        guard event.kind != .opened, event.kind != .finished else { return true }
        let attempt = Attempt(kind: event.kind, address: event.address, port: event.port, devicePort: event.devicePort)
        let last = lastFailure.updateValue(event.startedAt, forKey: attempt)
        if lastFailure.count > 1_000 { lastFailure = lastFailure.filter { event.startedAt.timeIntervalSince($0.value) < Self.repeatWindow } }
        return last.map { event.startedAt.timeIntervalSince($0) >= Self.repeatWindow } ?? true
    }

    func append(_ event: ConnectionEvent) {
        guard let handle, var line = try? JSONEncoder().encode(event) else { return }
        line.append(10)
        do {
            try handle.write(contentsOf: line)
        } catch {
            // Storage is full. Half a line would spoil the next one, so nothing more is written.
            close()
        }
    }

    func close() {
        try? handle?.close()
        handle = nil
    }
}
