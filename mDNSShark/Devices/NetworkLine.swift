// mDNSShark/Devices/NetworkLine.swift
import Foundation

/// The line above the device list: how many devices, and on which network.
enum NetworkLine {
    static func text(cidr: String, total: Int, isScanning: Bool) -> String {
        let network = cidr == "Unknown" || cidr.isEmpty ? nil : cidr
        return ["\(total) \(total == 1 ? "device" : "devices")", network, isScanning ? "Scanning…" : nil].compactMap { $0 }.joined(separator: " · ")
    }
}
