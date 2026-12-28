// PacketTunnel/ExchangeRecorder.swift
// Shared into the mDNSShark target (pbxproj exception set) so ExchangeRecorderTests can reach it.
import Foundation
import HTTPExchange
import os

/// Turns decrypted chunks into exchanges.log records. Not thread safe: the provider uses it on its log queue only.
/// Nothing here can throw or trap towards the tunnel; what cannot be recorded is counted and left out.
final class ExchangeRecorder {
    private struct Session {
        let assembler: ExchangeAssembler
        var bufferedBytes = 0
    }

    private static let lowMemory = 6 << 20
    private static let recoveredMemory = 10 << 20
    private static let maxRecentlyClosed = 512

    private let fileURL: URL
    private let limits: ExchangeLimits
    private let availableMemory: () -> Int
    private let fileCap: Int
    private let failureCap: Int
    private let append: (FileHandle, Data) throws -> Void
    private let logger = Logger(subsystem: "com.mDNSShark.PacketTunnel", category: "exchanges")

    private var handle: FileHandle?
    private var bytesWritten = 0
    private var failuresWritten = 0
    private var sessions: [UInt64: Session] = [:]
    /// Unfinished bytes of every open session together, held under `limits.inFlightBudget`.
    private(set) var bufferedBytes = 0
    /// Open sessions whose recording ended early; their later chunks are ignored.
    private var stoppedSessions: Set<UInt64> = []
    /// A chunk can be queued just after its session closed and must not open a new record; oldest first.
    private var recentlyClosed: [UInt64] = []
    private var memoryGuardEnabled = true
    private var memoryIsLow = false

    private(set) var exchangesWritten = 0
    /// Times the low memory guard switched bodies off.
    private(set) var lowMemoryEvents = 0
    /// Chunks dropped at enqueue because the queue was over its budget.
    private(set) var droppedChunks = 0
    private(set) var writeFailures = 0

    init(fileURL: URL, limits: ExchangeLimits, availableMemory: @escaping () -> Int = { Int(os_proc_available_memory()) },
         fileCap: Int = 64 << 20, failureCap: Int = 500,
         append: @escaping (FileHandle, Data) throws -> Void = { try $0.write(contentsOf: $1) }) {
        self.fileURL = fileURL
        self.limits = limits
        self.availableMemory = availableMemory
        self.fileCap = fileCap
        self.failureCap = failureCap
        self.append = append
    }

    func open() throws {
        guard CaptureFileProtection.create(at: fileURL) else { throw CocoaError(.fileWriteUnknown) }
        handle = try FileHandle(forWritingTo: fileURL)
        memoryGuardEnabled = availableMemory() > 0
        if !memoryGuardEnabled { logger.info("no memory figure from iOS; the low memory guard is off") }
    }

    func record(session: UInt64, direction: HTTPDirection, data: Data, meta: TLSSessionMeta) {
        guard let assembler = assembler(for: session, meta: meta) else { return }
        updateMemoryGuard()
        assembler.headsOnly = memoryIsLow || bytesWritten >= fileCap || bufferedBytes > limits.inFlightBudget / 2
        write(direction == .request ? assembler.feedRequest(data) : assembler.feedResponse(data))
        updateBufferedBytes(of: session)
        while bufferedBytes > limits.inFlightBudget, let largest = sessions.max(by: { $0.value.bufferedBytes < $1.value.bufferedBytes })?.key {
            stopRecording(largest)
        }
    }

    /// A chunk was dropped at enqueue, so the rest of this connection cannot be framed.
    func recordGap(session: UInt64, direction: HTTPDirection, bytes: Int, meta: TLSSessionMeta) {
        droppedChunks += 1
        guard let assembler = assembler(for: session, meta: meta) else { return }
        assembler.markGap(direction: direction, bytes: bytes)
        stopRecording(session)
    }

    func sessionClosed(_ session: UInt64, meta: TLSSessionMeta?, reason: CloseReason?) {
        guard handle != nil else { return }
        recentlyClosed.append(session)
        if recentlyClosed.count > Self.maxRecentlyClosed { recentlyClosed.removeFirst() }
        if stoppedSessions.remove(session) != nil { return }
        if sessions[session] != nil {
            finish(session, reason: reason)
        } else if case .failed = reason, let meta, failuresWritten < failureCap {
            failuresWritten += 1
            let known = meta.recorded
            write([HTTPExchangeRecord(sessionNumber: session, indexInSession: 0, host: known.host, destinationIP: known.destinationIP,
                                      destinationPort: known.destinationPort, upstreamVerified: known.upstreamVerified,
                                      startedAt: meta.openedAt, closeReason: reason)])
        }
    }

    /// Writes what every open session has so far.
    func finishAll(reason: CloseReason) {
        for session in sessions.keys.sorted() { finish(session, reason: reason) }
    }

    /// Puts the file on disk before the phone sleeps.
    func flush() {
        try? handle?.synchronize()
    }

    /// Later calls do nothing.
    func close() {
        try? handle?.close()
        handle = nil
        sessions = [:]
        bufferedBytes = 0
    }

    // MARK: - Sessions

    /// Nil when this session is no longer recorded or the recorder is closed.
    private func assembler(for session: UInt64, meta: TLSSessionMeta) -> ExchangeAssembler? {
        if let known = sessions[session] { return known.assembler }
        guard handle != nil, !stoppedSessions.contains(session), !recentlyClosed.contains(session) else { return nil }
        let assembler = ExchangeAssembler(sessionNumber: session, meta: meta.recorded, limits: limits)
        sessions[session] = Session(assembler: assembler)
        return assembler
    }

    private func updateBufferedBytes(of session: UInt64) {
        guard let held = sessions[session] else { return }
        let bytes = held.assembler.bufferedBytes
        bufferedBytes += bytes - held.bufferedBytes
        sessions[session]?.bufferedBytes = bytes
    }

    /// Ends recording of an open session now, because its memory is only freed by finishing it.
    private func stopRecording(_ session: UInt64) {
        finish(session, reason: .capExceeded)
        stoppedSessions.insert(session)
    }

    private func finish(_ session: UInt64, reason: CloseReason?) {
        guard let held = sessions.removeValue(forKey: session) else { return }
        bufferedBytes -= held.bufferedBytes
        write(held.assembler.finish(reason: reason))
    }

    /// Switches off under 6 MiB and back on over 10 MiB, so it cannot flicker around one value.
    private func updateMemoryGuard() {
        guard memoryGuardEnabled else { return }
        let available = availableMemory()
        if memoryIsLow {
            memoryIsLow = available <= Self.recoveredMemory
        } else if available < Self.lowMemory {
            memoryIsLow = true
            lowMemoryEvents += 1
        }
    }

    // MARK: - File

    private func write(_ records: [HTTPExchangeRecord]) {
        for record in records {
            guard let handle else { return }
            do {
                let line = try ExchangeLineCoding.encode(record)
                try append(handle, line)
                bytesWritten += line.count
                exchangesWritten += 1
            } catch {
                if writeFailures == 0 { logger.error("exchange not written: \(String(describing: error), privacy: .private)") }
                writeFailures += 1
                // A full disk can leave half a line, which would also spoil the next one.
                try? handle.truncate(atOffset: UInt64(bytesWritten))
            }
        }
    }
}
