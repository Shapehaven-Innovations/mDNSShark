// mDNSShark/Shared/DeviceModel.swift
import Foundation

/// The hardware model identifier, read locally with `uname`.
enum DeviceModel {
    /// e.g. "iPhone12,1"; the Simulator reports the Mac's architecture.
    static var machine: String {
        #if DEBUG
        // Debug builds only: lets the Security card be checked for any model in the Simulator.
        if let forced = ProcessInfo.processInfo.environment["MDNSSHARK_DEBUG_MACHINE"] { return forced }
        #endif
        var info = utsname()
        uname(&info)
        return withUnsafeBytes(of: &info.machine) { String(bytes: $0.prefix { $0 != 0 }, encoding: .utf8) } ?? ""
    }

    /// Read from the model, because an iPad runs this iPhone app with the phone interface idiom.
    static var isPad: Bool { machine.hasPrefix("iPad") }
}
