import Foundation

/// Everything one device sent or showed in a scan, as received. The recognition rules read only this.
public struct RecognitionEvidence: Equatable, Sendable {
    public enum Field: String, CaseIterable, Codable, Sendable {
        case service, instance, serverHeader, title, realm, certificateSubject, sshBanner, upnpType, productName, hostName, manufacturer, openPort,
             cookieName, generator, poweredBy, heading, searchTarget, certificateOrganization, certificateIssuer
    }

    /// Values per field, as received. TXT values are separate because a rule names the service and the key.
    public private(set) var values: [Field: [String]] = [:]
    /// Service type without its trailing dot to one TXT record per instance, so two instances never mix.
    public private(set) var txt: [String: [[String: String]]] = [:]

    public init() {}

    public var isEmpty: Bool { values.isEmpty && txt.isEmpty }

    /// Adds a value; nil and empty ones are nothing received.
    public mutating func add(_ field: Field, _ value: String?) {
        guard let value, !value.isEmpty else { return }
        values[field, default: []].append(value)
    }

    public mutating func addService(type: String, name: String, txt record: [String: String]) {
        let type = type.hasSuffix(".") ? String(type.dropLast()) : type
        add(.service, type)
        add(.instance, name)
        if !record.isEmpty { txt[type, default: []].append(record) }
    }
}
