import Foundation

/// Memory caps for recording; the extension picks a profile once at tunnel start.
public struct ExchangeLimits: Sendable, Equatable {
    public var maxHead: Int
    public var maxRequestBody: Int
    public var maxResponseBody: Int
    public var inFlightBudget: Int
    /// Cost of the chunks that may wait for the recording queue, see `EnqueueBudget`.
    public var queueBudget: Int
    public var captureRequestBodies = true
    public var captureResponseBodies = true

    public init(maxHead: Int, maxRequestBody: Int, maxResponseBody: Int, inFlightBudget: Int, queueBudget: Int = 6 << 20,
                captureRequestBodies: Bool = true, captureResponseBodies: Bool = true) {
        self.maxHead = maxHead
        self.maxRequestBody = maxRequestBody
        self.maxResponseBody = maxResponseBody
        self.inFlightBudget = inFlightBudget
        self.queueBudget = queueBudget
        self.captureRequestBodies = captureRequestBodies
        self.captureResponseBodies = captureResponseBodies
    }

    public static let standard = ExchangeLimits(maxHead: 65_536, maxRequestBody: 262_144, maxResponseBody: 131_072, inFlightBudget: 4 << 20)
    public static let small = ExchangeLimits(maxHead: 16_384, maxRequestBody: 65_536, maxResponseBody: 32_768, inFlightBudget: 1 << 20,
                                             queueBudget: 2 << 20)

    /// Under 24 MiB, or 0 when the system gives no figure, picks the small profile.
    public static func profile(availableMemory: Int) -> ExchangeLimits {
        availableMemory < 24 << 20 ? .small : .standard
    }
}
