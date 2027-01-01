import Foundation

/// One value decoded from what a Bluetooth device broadcasts, with the bytes it was read from.
public struct BLEDetail: Hashable, Sendable {
    /// `published` when the maker or a standard describes the layout, `observed` when only research or open code does.
    public enum Basis: Sendable { case published, observed }

    /// What is shown together, for example "Apple Nearby Info".
    public var frame: String
    public var label: String
    public var value: String
    /// Uppercase hex. Always set for an observed value, so the reading can be checked.
    public var raw: String?
    public var basis: Basis
    /// Shown without unfolding.
    public var isMain: Bool
    /// The element it was read from, set by the parser.
    public var source: BLEHeardElements.Key?
    public var heardAt: Date?

    public init(frame: String, label: String, value: String, raw: String? = nil, basis: Basis = .published, isMain: Bool = false,
                source: BLEHeardElements.Key? = nil, heardAt: Date? = nil) {
        self.frame = frame
        self.label = label
        self.value = value
        self.raw = raw
        self.basis = basis
        self.isMain = isMain
        self.source = source
        self.heardAt = heardAt
    }
}
