// mDNSShark/Analysis/CaptureTimeline.swift
import Foundation

/// Bytes over the time of one capture, in at most `maxBuckets` equal steps. The steps double in length as the capture grows.
struct CaptureTimeline: Equatable {
    struct Bucket: Equatable {
        var received: Int64 = 0
        var sent: Int64 = 0
    }

    static let maxBuckets = 64

    private(set) var start: Date?
    private(set) var end: Date?
    private(set) var bucketSeconds: TimeInterval = 1
    private(set) var buckets: [Bucket] = []
    /// Received and sent together in the busiest second.
    private(set) var peakBytesPerSecond: Int64 = 0
    private var seconds: [Int: Int64] = [:]

    var duration: TimeInterval {
        guard let start, let end else { return 0 }
        return end.timeIntervalSince(start)
    }

    func date(ofBucket index: Int) -> Date? { start?.addingTimeInterval(Double(index) * bucketSeconds) }

    mutating func add(_ packet: PacketModel) {
        let bytes = Int64(packet.length), offset = extend(to: packet.timestamp)
        let index = Int(offset / bucketSeconds)
        if packet.direction == .inbound { buckets[index].received += bytes } else if packet.direction == .outbound { buckets[index].sent += bytes } else { return }
        let total = seconds[Int(offset), default: 0] + bytes
        seconds[Int(offset)] = total
        peakBytesPerSecond = max(peakBytesPerSecond, total)
    }

    /// Makes room for this time and returns its distance from the start. A packet logged late, from before the start, counts at the start.
    @discardableResult
    mutating func extend(to date: Date) -> TimeInterval {
        let first = start ?? date
        start = first
        end = max(end ?? date, date)
        let offset = max(0, date.timeIntervalSince(first))
        while Int(offset / bucketSeconds) >= Self.maxBuckets { halve() }
        let needed = Int(offset / bucketSeconds) + 1
        if buckets.count < needed { buckets += Array(repeating: Bucket(), count: needed - buckets.count) }
        return offset
    }

    private mutating func halve() {
        buckets = stride(from: 0, to: buckets.count, by: 2).map { index in
            guard index + 1 < buckets.count else { return buckets[index] }
            return Bucket(received: buckets[index].received + buckets[index + 1].received, sent: buckets[index].sent + buckets[index + 1].sent)
        }
        bucketSeconds *= 2
    }
}
