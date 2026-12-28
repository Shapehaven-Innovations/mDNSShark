// mDNSShark/Packets/DecryptedEmptyState.swift
import Foundation

/// The empty Decrypted list, which only says it waits when something can still arrive.
struct DecryptedEmptyState: Equatable {
    var title: String
    var text: String

    static func make(isCapturing: Bool, hasAccess: Bool, inspectionOn: Bool, hasCertificate: Bool, recordingOn: Bool) -> DecryptedEmptyState {
        guard isCapturing, hasAccess else {
            return .init(title: isCapturing ? "No decrypted requests" : "No packets",
                         text: "Decrypted requests and responses appear here while TLS Inspection is on in Settings and the mDNSShark CA is installed and trusted. Hosts on the Bypass List are relayed without decryption.")
        }
        guard inspectionOn else {
            return .init(title: "TLS Inspection is off", text: "Turn it on in Settings to decrypt HTTPS.")
        }
        guard hasCertificate else {
            return .init(title: "No CA certificate", text: "Generate or import a CA certificate in Settings, then install and trust it on this device.")
        }
        guard recordingOn else {
            return .init(title: "Recording is off", text: "Only request text is listed. Turn on Record requests and responses in Settings, then start a new capture.")
        }
        return .init(title: "Waiting for HTTPS connections…", text: "Only traffic from now on is decrypted; earlier rows stay encrypted.")
    }
}
