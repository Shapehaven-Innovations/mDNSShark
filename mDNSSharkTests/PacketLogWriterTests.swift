// mDNSSharkTests/PacketLogWriterTests.swift
import Testing
import Foundation
@testable import mDNSShark

@Suite("PacketLogWriter writes lines the app can read, in batches")
struct PacketLogWriterTests {
    private let queue = DispatchQueue(label: "PacketLogWriterTests")
    private let url = FileManager.default.temporaryDirectory.appendingPathComponent("packetlog-\(UUID().uuidString).log")

    private func packet(_ number: Int, text: String? = nil) -> PacketModel {
        PacketModel(frameNumber: number, timestamp: Date(timeIntervalSince1970: 1_700_000_000.123), sourceIP: "10.0.0.2", destinationIP: "1.1.1.1",
                    sourcePort: 5000, destinationPort: 443, protocolName: "HTTPS", length: 60, info: "[ACK]", hexDump: "45 00", payloadText: text)
    }

    private func frames() throws -> [Int] {
        try Data(contentsOf: url).split(separator: 10).map {
            try #require((JSONSerialization.jsonObject(with: $0) as? [String: Any])?["frameNumber"] as? Int)
        }
    }

    /// JSONEncoder is the reference: both lines must hold the same keys and values.
    @Test(arguments: [
        "plain", "", "quote \" slash \\ / newline \n return \r tab \t", "\u{0}\u{1}\u{1f}\u{7f}\u{8}\u{c}", "é 漢字 🦈 e\u{301} \u{2028}\u{feff}"
    ])
    func aLineEqualsTheEncodersOutput(text: String) throws {
        let full = PacketModel(frameNumber: 7, timestamp: Date(timeIntervalSince1970: 1_700_000_000.987), sourceIP: "fe80::1", destinationIP: text,
                               sourcePort: 1, destinationPort: 65535, protocolName: "IP(\(text))", length: 1500, info: text,
                               hexDump: PacketParser.hexDump(Data(repeating: 0xAB, count: 5000)), payloadText: text,
                               direction: .inbound, isReconstructed: true, decryptedSequence: 3, captureSource: .mdnsListener)
        let sparse = PacketModel(frameNumber: 0, sourceIP: text, destinationIP: "", protocolName: "TCP", length: 0, info: text, hexDump: "")
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        for model in [full, sparse] {
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .custom { date, encoder in
                var container = encoder.singleValueContainer()
                try container.encode(formatter.string(from: date))
            }
            var line: [UInt8] = []
            PacketLogLine.append(model, to: &line)
            #expect(line.last == 10)
            #expect(line.filter { $0 == 10 }.count == 1)
            let written = try #require(JSONSerialization.jsonObject(with: Data(line)) as? NSDictionary)
            let reference = try #require(JSONSerialization.jsonObject(with: encoder.encode(model)) as? NSDictionary)
            #expect(written == reference)
        }
    }

    @Test func packetsReachTheFileWithoutAClose() throws {
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = PacketLogWriter(queue: queue)
        queue.sync {
            writer.open(url)
            for number in 1...3 { writer.append(packet(number)) }
        }
        queue.sync {}
        #expect(try frames() == [1, 2, 3])
    }

    @Test func aBusyQueueWritesInBatches() throws {
        defer { try? FileManager.default.removeItem(at: url) }
        var sizes: [Int] = []
        let writer = PacketLogWriter(queue: queue) { handle, data in
            sizes.append(data.count)
            try handle.write(contentsOf: data)
        }
        queue.sync {
            writer.open(url)
            for number in 1...2000 { writer.append(packet(number)) }
            writer.close()
        }
        #expect(try frames() == Array(1...2000))
        #expect(sizes.count < 20)
        #expect(sizes.allSatisfy { $0 < 2 * PacketLogWriter.batchSize })
    }

    @Test func aBatchCutShortKeepsItsWholeLines() throws {
        defer { try? FileManager.default.removeItem(at: url) }
        var writes = 0
        let writer = PacketLogWriter(queue: queue) { handle, data in
            writes += 1
            guard writes == 1 else { return try handle.write(contentsOf: data) }
            // Two of three lines and a part of the last one land, then storage is full.
            try handle.write(contentsOf: data.dropLast(10))
            throw CocoaError(.fileWriteOutOfSpace)
        }
        queue.sync {
            writer.open(url)
            for number in 1...3 { writer.append(packet(number)) }
            writer.flush()
            writer.append(packet(4))
            writer.close()
        }
        #expect(try frames() == [1, 2, 4])
    }

    @Test func aFailedWriteLeavesOnlyWholeLines() throws {
        defer { try? FileManager.default.removeItem(at: url) }
        var writes = 0
        let writer = PacketLogWriter(queue: queue) { handle, data in
            writes += 1
            if writes == 2 {
                try handle.write(contentsOf: data.prefix(10))
                throw CocoaError(.fileWriteOutOfSpace)
            }
            try handle.write(contentsOf: data)
        }
        queue.sync {
            writer.open(url)
            for number in 1...3 {
                writer.append(packet(number))
                writer.flush()
            }
            writer.close()
        }
        #expect(try frames() == [1, 3])
    }
}
