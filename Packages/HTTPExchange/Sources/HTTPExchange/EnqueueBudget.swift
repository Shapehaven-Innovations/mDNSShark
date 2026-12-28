import Foundation

/// Bounds the bytes waiting for the recording queue. A plain value: the caller keeps it behind its own lock.
public struct EnqueueBudget: Sendable {
    public let limit: Int
    public private(set) var queued = 0

    public init(limit: Int) { self.limit = limit }

    /// The estimated memory of one waiting chunk. Request chunks also become a packets.log entry with hex and text copies.
    public static func cost(of bytes: Int, direction: HTTPDirection) -> Int {
        bytes * (direction == .request ? 5 : 2)
    }

    /// False when the chunk must be dropped; nothing is counted then.
    public mutating func admit(cost: Int) -> Bool {
        guard cost <= limit - queued else { return false }
        queued += cost
        return true
    }

    public mutating func release(cost: Int) {
        queued = max(0, queued - cost)
    }
}
