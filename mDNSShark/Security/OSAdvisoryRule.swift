// mDNSShark/Security/OSAdvisoryRule.swift
import Foundation

/// Pure rule for CVE-2026-114015: the first build of each iOS line that has Apple's fix (support.apple.com/en-us/100100, 2026-12-21).
/// No UIKit, so the tests drive it with any version and model.
enum OSAdvisoryRule {
    static let cveID = "CVE-2026-114015"
    static let referenceURL = URL(string: "https://support.apple.com/en-us/100100")!
    static let updatePath = "Settings > General > Software Update"
    /// Fixed identity for the device running the app, so its finding keeps the same key across assessments.
    static let phoneDeviceID = UUID(uuidString: "00000000-0000-4000-8000-00000000CA15")!

    enum Status: Equatable { case affected, fixed, unknown }

    struct Fix {
        let minor: Int
        let patch: Int
        /// A line Apple has not fixed for this device type: every version of it is affected.
        static let none = Fix(minor: .max, patch: 0)
    }

    // Keyed by major version; a major with no entry gives `.unknown` and no warning.
    static let iPhone: [Int: Fix] = [17: .none, 18: Fix(minor: 7, patch: 13), 26: .none, 27: Fix(minor: 3, patch: 1)]
    static let iPad: [Int: Fix] = [17: Fix(minor: 7, patch: 12), 18: Fix(minor: 7, patch: 13),
                                   26: Fix(minor: 7, patch: 5), 27: Fix(minor: 3, patch: 1)]

    static func status(_ v: OperatingSystemVersion, isPad: Bool) -> Status {
        guard let fix = (isPad ? iPad : iPhone)[v.majorVersion] else { return .unknown }
        let below = v.minorVersion < fix.minor || (v.minorVersion == fix.minor && v.patchVersion < fix.patch)
        return below ? .affected : .fixed
    }

    // MARK: - Model

    enum ModelClass: Equatable { case xsClass, iPhone11OrLater, unknown }

    /// `machine` is `utsname.machine`. Older iPhones, every iPad and the Simulator are `.unknown`.
    static func modelClass(machine: String) -> ModelClass {
        if ["iPhone11,2", "iPhone11,4", "iPhone11,6", "iPhone11,8"].contains(machine) { return .xsClass }
        guard machine.hasPrefix("iPhone"),
              let major = machine.dropFirst("iPhone".count).split(separator: ",").first.flatMap({ Int($0) }),
              major >= 12 else { return .unknown }
        return .iPhone11OrLater
    }

    /// The version that fixes each known model; a nil value means Apple has no fix for it (none today).
    static let fixByClass: [ModelClass: String?] = [.xsClass: "18.7.13", .iPhone11OrLater: "27.3.1"]

    static func fixedVersion(for model: ModelClass) -> String? { fixByClass[model] ?? nil }

    // MARK: - Text

    /// Everything the Security row and its Details sheet show.
    struct Advisory: Equatable {
        let title: String
        /// What the row asks for: "Update in Settings" or "Tap to read more".
        let action: String
        var subtitle: String { "\(OSAdvisoryRule.cveID) · \(action)" }
        /// Nil when there is no update to install.
        let path: String?
        let details: String
        let finding: SecurityFinding
    }

    static func advisory(_ v: OperatingSystemVersion, isPad: Bool, machine: String,
                         fixes: [ModelClass: String?] = fixByClass) -> Advisory? {
        guard status(v, isPad: isPad) == .affected else { return nil }
        let system = isPad ? "iPadOS" : "iOS"
        // An entry holding nil is "no fix"; a missing entry is an unknown model.
        let entry = fixes[modelClass(machine: machine)]
        let hasNoFix = entry.map { $0 == nil } ?? false

        let title: String
        if hasNoFix {
            title = "No iOS fix for this iPhone"
        } else if let version = entry ?? nil {
            title = "Update to iOS \(version)"
        } else {
            title = "Update \(system)"
        }
        let action = hasNoFix ? "Tap to read more" : "Update in Settings"
        let fixedIn = isPad
            ? "iPadOS 17.7.12, 18.7.13, 26.7.5 and 27.3.1, depending on the model."
            : "iOS 18.7.13 (iPhone XS, XS Max and XR) and iOS 27.3.1 (iPhone 11 and later)."
        let details = "\(system) \(v.majorVersion).\(v.minorVersion).\(v.patchVersion) is affected by \(cveID), a certificate validation flaw. "
            + "Someone controlling the network, such as public Wi-Fi, may be able to intercept traffic. Apple fixed it in \(fixedIn)"
            + (hasNoFix ? " Apple has not released a fix for this model. Use only networks you trust until it does." : "")

        let finding = SecurityFinding(
            deviceID: phoneDeviceID,
            deviceName: isPad ? "This iPad" : "This iPhone",
            deviceIcon: isPad ? "ipad" : "iphone",
            severity: .warning,
            title: title,
            description: details,
            recommendation: hasNoFix
                ? "Use only networks you trust until Apple releases a fix for this model."
                : "Open \(updatePath) and install the update offered for this device.",
            source: .thisPhone,
            cveID: cveID,
            referenceURL: referenceURL
        )
        return Advisory(title: title, action: action, path: hasNoFix ? nil : updatePath, details: details, finding: finding)
    }
}
