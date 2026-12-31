import Foundation

extension WidgetSnapshot {
    public static let historyLimit = 12
    public static let newDevicesLimit = 50
    public static let maxBytes = 65_536

    /// Appends a sample (newest last) and keeps only the newest `historyLimit`.
    public static func appending(_ sample: ScanSample, to history: [ScanSample]) -> [ScanSample] {
        Array((history + [sample]).suffix(historyLimit))
    }

    /// Drops new devices, then the oldest history until the encoding fits.
    public func trimmedToFit(maxBytes: Int = WidgetSnapshot.maxBytes) -> WidgetSnapshot {
        var copy = self
        func size(_ s: WidgetSnapshot) -> Int { (try? SnapshotCoding.encode(s).count) ?? 0 }
        while size(copy) > maxBytes {
            if !copy.newDevices.isEmpty {
                copy.newDevices.removeLast()
            } else if !copy.history.isEmpty {
                copy.history.removeFirst()
            } else {
                break
            }
        }
        return copy
    }
}
