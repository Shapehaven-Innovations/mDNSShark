import Foundation

enum DevicesFilter: String, CaseIterable, Identifiable {
    case lan = "LAN", bluetooth = "Bluetooth", requests = "Requests"
    var id: String { rawValue }
}
