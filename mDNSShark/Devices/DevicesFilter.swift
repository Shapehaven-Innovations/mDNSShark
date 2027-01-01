import CoreNFC
import Foundation

enum DevicesFilter: String, CaseIterable, Identifiable {
    case lan = "LAN", bluetooth = "Bluetooth", nfc = "NFC"
    var id: String { rawValue }

    /// An iPad has no NFC reader.
    static let available = allCases.filter { $0 != .nfc || NFCTagReaderSession.readingAvailable }
}
