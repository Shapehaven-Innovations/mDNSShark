// PacketTunnel/PacketLogWriter.swift
// Shared into the mDNSShark target (pbxproj exception set) so PacketLogWriterTests can reach it.
import Foundation

/// Writes packets.log, one JSON object per line, as PacketModel's decoder reads it.
/// Used only on `queue`; lines are written in batches, because one write per packet was slower than a fast upload.
final class PacketLogWriter {
    static let batchSize = 64 * 1024

    private let queue: DispatchQueue
    private let write: (FileHandle, Data) throws -> Void
    private var handle: FileHandle?
    private var pending: [UInt8] = []
    private var isFlushQueued = false
    /// The end of the last whole line.
    private var writtenLength: UInt64 = 0

    init(queue: DispatchQueue, write: @escaping (FileHandle, Data) throws -> Void = { try $0.write(contentsOf: $1) }) {
        self.queue = queue
        self.write = write
    }

    /// Empties the file and starts writing to it.
    func open(_ url: URL) {
        CaptureFileProtection.create(at: url)
        handle = try? FileHandle(forWritingTo: url)
        writtenLength = 0
    }

    func append(_ packet: PacketModel) {
        guard handle != nil else { return }
        PacketLogLine.append(packet, to: &pending)
        if pending.count >= Self.batchSize {
            flush()
        } else if !isFlushQueued {
            // Runs behind the packets already waiting, so an idle queue writes at once and a busy one in batches.
            isFlushQueued = true
            queue.async { [weak self] in
                self?.isFlushQueued = false
                self?.flush()
            }
        }
    }

    func flush() {
        guard let handle, !pending.isEmpty else { return }
        let batch = Data(pending)
        pending.removeAll(keepingCapacity: pending.count <= 2 * Self.batchSize)
        do {
            // The throwing call, because write(_:) crashes the tunnel when storage is full.
            try write(handle, batch)
            writtenLength += UInt64(batch.count)
        } catch {
            // Whole lines that reached the file stay, as the app may have read them. Half a line would spoil the next one.
            let end = (try? handle.seekToEnd()) ?? writtenLength
            let landed = batch.prefix(Int(end - min(end, writtenLength)))
            writtenLength += UInt64(landed.lastIndex(of: 10).map { $0 + 1 } ?? 0)
            try? handle.truncate(atOffset: writtenLength)
        }
    }

    func synchronize() {
        flush()
        try? handle?.synchronize()
    }

    func close() {
        flush()
        try? handle?.close()
        handle = nil
    }
}

/// The same JSON that JSONEncoder makes from a PacketModel, at a fraction of its time.
enum PacketLogLine {
    // Fractional seconds keep sub-second packet timing.
    private nonisolated(unsafe) static let dateFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    static func append(_ packet: PacketModel, to out: inout [UInt8]) {
        out.append(contentsOf: "{\"id\":\"".utf8)
        out.append(contentsOf: packet.id.uuidString.utf8)
        out.append(contentsOf: "\"".utf8)
        number("frameNumber", packet.frameNumber, &out)
        string("timestamp", dateFormatter.string(from: packet.timestamp), &out)
        string("sourceIP", packet.sourceIP, &out)
        string("destinationIP", packet.destinationIP, &out)
        number("sourcePort", packet.sourcePort, &out)
        number("destinationPort", packet.destinationPort, &out)
        string("protocolName", packet.protocolName, &out)
        number("length", packet.length, &out)
        string("info", packet.info, &out)
        string("hexDump", packet.hexDump, &out)
        string("payloadText", packet.payloadText, &out)
        string("direction", packet.direction.rawValue, &out)
        out.append(contentsOf: packet.isReconstructed ? ",\"isReconstructed\":true".utf8 : ",\"isReconstructed\":false".utf8)
        number("decryptedSequence", packet.decryptedSequence, &out)
        string("captureSource", packet.captureSource.rawValue, &out)
        out.append(contentsOf: "}\n".utf8)
    }

    private static func key(_ name: String, _ out: inout [UInt8]) {
        out.append(contentsOf: ",\"".utf8)
        out.append(contentsOf: name.utf8)
        out.append(contentsOf: "\":".utf8)
    }

    private static func number(_ name: String, _ value: Int?, _ out: inout [UInt8]) {
        guard let value else { return }
        key(name, &out)
        out.append(contentsOf: String(value).utf8)
    }

    private static func string(_ name: String, _ value: String?, _ out: inout [UInt8]) {
        guard var value else { return }
        key(name, &out)
        out.append(UInt8(ascii: "\""))
        value.withUTF8 { bytes in
            // Runs that need no escape are copied whole.
            var start = 0
            for index in bytes.indices where bytes[index] < 0x20 || bytes[index] == 0x22 || bytes[index] == 0x5C {
                out.append(contentsOf: bytes[start..<index])
                escape(bytes[index], &out)
                start = index + 1
            }
            out.append(contentsOf: bytes[start...])
        }
        out.append(UInt8(ascii: "\""))
    }

    private static func escape(_ byte: UInt8, _ out: inout [UInt8]) {
        switch byte {
        case 0x22: out.append(contentsOf: "\\\"".utf8)
        case 0x5C: out.append(contentsOf: "\\\\".utf8)
        case 0x0A: out.append(contentsOf: "\\n".utf8)
        case 0x0D: out.append(contentsOf: "\\r".utf8)
        case 0x09: out.append(contentsOf: "\\t".utf8)
        default:
            let digits: StaticString = "0123456789abcdef"
            out.append(contentsOf: "\\u00".utf8)
            out.append(digits.utf8Start[Int(byte >> 4)])
            out.append(digits.utf8Start[Int(byte & 0x0F)])
        }
    }
}
