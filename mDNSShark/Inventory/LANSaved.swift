import Foundation

extension LANRecord {
    /// The saved name, else the last observed name, else the last address.
    var offlineTitle: String {
        let named = userName?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let named, !named.isEmpty { return named }
        return lastObserved.name ?? lastObserved.ip ?? "Unknown device"
    }

    /// The raw host shown under a saved name, nil when the record has no name or no observed host.
    var offlineRawHost: String? {
        guard offlineTitle != lastObserved.name else { return nil }
        return lastObserved.name
    }

    /// The user's chosen type, else the last observed one.
    var offlineType: DeviceType {
        (typeOverride ?? lastObserved.type).flatMap(DeviceType.init(rawValue:)) ?? .unknown
    }

    var offlineIcon: String { icon ?? offlineType.symbol }
}

/// What a live row shows from its saved record: the user's own fields, never the scan's.
struct LANSaved: Equatable {
    var recordID: UUID
    var firstSeen: Date
    var name: String?
    var icon: String?
    var notes: String
    /// True when the record is known only by IP address, so its name is shown as "Name (by address)".
    var byAddress: Bool
    var enteredMAC: String?
    /// True when the user changed something on the record, so the detail screen calls it saved by them.
    var isEdited: Bool
    /// The raw `DeviceType` the user chose instead of the detected one; nil follows the scan.
    var typeOverride: String?
    /// The user's status: nil is Not set, true Known, false Unrecognized.
    var known: Bool?
    var fccID: String?
    var fccIsModule: Bool

    init(record: LANRecord) {
        recordID = record.id
        firstSeen = record.firstSeen
        let trimmed = record.userName?.trimmingCharacters(in: .whitespacesAndNewlines)
        name = (trimmed?.isEmpty ?? true) ? nil : trimmed
        icon = record.icon
        notes = record.notes
        byAddress = record.isAddressEntry
        enteredMAC = record.enteredMAC
        isEdited = record.isEdited
        typeOverride = record.typeOverride
        known = record.known
        fccID = record.fccID
        fccIsModule = record.fccIsModule ?? false
    }

    var isUnrecognized: Bool { known == false }
    /// Named, edited or Known, and not marked Unrecognized.
    var isYours: Bool { !isUnrecognized && isEdited }

    /// The name with its qualifier, nil when the user gave none.
    var displayName: String? { name.map { byAddress ? "\($0) (by address)" : $0 } }
}

/// What the inventory says about a row's saved fields.
enum LANOverlay: Equatable {
    case saved(LANSaved)
    /// The last pass decided this row has no record of its own (unmatched, held, ambiguous or forgotten).
    case none
    /// The inventory has not decided this row yet, so the row keeps what it showed.
    case undecided
}

/// The fields the editor changes.
struct LANEdit: Equatable {
    var name: String
    var icon: String?
    var notes: String
    /// The phone's own Wi-Fi address as typed; empty clears it.
    var enteredMAC: String
    /// The raw `DeviceType` chosen when it differs from the detected one; nil follows the scan.
    var typeOverride: String?
    /// nil is Not set, true Known, false Unrecognized.
    var known: Bool?

    init(name: String = "", icon: String? = nil, notes: String = "", enteredMAC: String = "",
         typeOverride: String? = nil, known: Bool? = nil) {
        self.name = name
        self.icon = icon
        self.notes = notes
        self.enteredMAC = enteredMAC
        self.typeOverride = typeOverride
        self.known = known
    }

    var isEmpty: Bool {
        name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && icon == nil
            && notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && typeOverride == nil && known == nil
            && enteredMAC.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
}

enum LANEditError: Error, Equatable {
    case disabled(String)
    case invalidMAC
    /// Well formed, but no single device owns it: all zeros, all ones, multicast or a VRRP virtual router address.
    case notOwnMAC
    case nothingToSaveAgainst

    var message: String {
        switch self {
        case .disabled(let reason): return reason
        case .invalidMAC: return "Enter the address as six pairs of letters and numbers, like aa:bb:cc:dd:ee:ff."
        case .notOwnMAC:
            return "Not a device's own address: all zeros, all ones, 02:00:00:00:00:00, a multicast address "
                + "or a shared virtual router address."
        case .nothingToSaveAgainst: return "This device has not been heard in a finished scan yet, so it cannot be saved. Scan again and retry."
        }
    }

    /// Why `LANMatcher.normalizeMAC` refused a typed address: its shape, or that no single device owns it.
    static func forMAC(_ typed: String) -> LANEditError {
        LANMatcher.macOctets(typed) == nil ? .invalidMAC : .notOwnMAC
    }
}

enum LANEditAvailability: Equatable {
    case available
    case disabled(String)
}
