// mDNSShark/Devices/LANViewOrder.swift
import Foundation

/// How the LAN device list is ordered. Settings stores the choice and the Devices list applies it.
enum LANViewOrder: String, CaseIterable, Identifiable {
    case unrecognizedFirst, savedFirst, ipAddress

    static let storageKey = "lanViewOrder"
    static let `default` = LANViewOrder.unrecognizedFirst

    var id: String { rawValue }

    var label: String {
        switch self {
        case .unrecognizedFirst: return "Unrecognized first"
        case .savedFirst: return "Saved first"
        case .ipAddress: return "IP address"
        }
    }

    /// The sort group for a row, lowest first. IP address puts every row in one group, so the list keeps its scan order.
    func rank(for saved: LANSaved?) -> Int {
        let unrecognized = saved?.isUnrecognized == true
        let yours = saved?.isYours == true
        switch self {
        case .unrecognizedFirst: return unrecognized ? 0 : yours ? 2 : 1
        case .savedFirst: return yours ? 0 : unrecognized ? 1 : 2
        case .ipAddress: return 0
        }
    }
}
