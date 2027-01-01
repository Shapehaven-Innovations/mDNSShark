// mDNSShark/Shared/X509Summary.swift
import Foundation
import Security
import CryptoKit
import DeviceFingerprint

/// Reads the display fields of a DER certificate. The input comes from devices on the network, so every read is bounds checked.
enum X509Summary {
    /// Nil when the bytes are not a certificate; a field that cannot be read stays nil.
    static func make(der: Data, verifiedBySystem: Bool? = nil) -> TLSCertificateSummary? {
        var outer = Reader(bytes: [UInt8](der))
        guard var certificate = outer.enter(0x30), var tbs = certificate.enter(0x30) else { return nil }
        if tbs.nextTag == 0xA0 { tbs.skip() }
        guard let serial = tbs.content(0x02), var signature = tbs.enter(0x30), let issuer = tbs.element(0x30), var validity = tbs.enter(0x30),
              let subject = tbs.element(0x30) else { return nil }
        let notBefore = validity.time(), notAfter = validity.time()
        let keyKind = tbs.enter(0x30).flatMap { key in
            var key = key
            var algorithm = key.enter(0x30)
            return algorithm?.content(0x06).map(oid)
        }
        var sans: [String] = [], names: [String] = []
        while let tag = tbs.nextTag {
            if tag == 0xA3, var wrapper = tbs.enter(0xA3), let extensions = wrapper.enter(0x30) {
                sans = subjectAltNames(extensions)
                names = extensionNames(extensions)
            } else if !tbs.skip() { break }
        }
        let subjectFields = fields(subject), issuerFields = fields(issuer), digits = hex(serial)
        return TLSCertificateSummary(
            subjectCN: subjectFields.first { $0.label == commonName }?.value, issuerCN: issuerFields.first { $0.label == commonName }?.value,
            sans: sans.map(\.removingControls), notBefore: notBefore, notAfter: notAfter,
            sha256: SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined(),
            isSelfSigned: subject == issuer, verifiedBySystem: verifiedBySystem, subject: subjectFields, issuer: issuerFields,
            // A leading zero byte only marks the number as positive.
            serial: digits.count > 2 && digits.hasPrefix("00") ? String(digits.dropFirst(2)) : digits,
            publicKey: publicKey(der) ?? keyKind, signatureAlgorithm: signature.content(0x06).map { algorithms[oid($0)] ?? oid($0) }, extensions: names)
    }

    static func make(_ certificate: SecCertificate, verifiedBySystem: Bool? = nil) -> TLSCertificateSummary? {
        make(der: SecCertificateCopyData(certificate) as Data, verifiedBySystem: verifiedBySystem)
    }

    // MARK: fields

    private static let commonName = "Common name"
    private static let nameLabels = ["2.5.4.3": commonName, "2.5.4.5": "Serial number", "2.5.4.6": "Country", "2.5.4.7": "Locality", "2.5.4.8": "State", "2.5.4.10": "Organization",
                                     "2.5.4.11": "Unit", "1.2.840.113549.1.9.1": "Email", "0.9.2342.19200300.100.1.25": "Domain component"]
    private static let algorithms = ["1.2.840.113549.1.1.4": "MD5 with RSA", "1.2.840.113549.1.1.5": "SHA-1 with RSA", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.113549.1.1.11": "SHA-256 with RSA",
                                     "1.2.840.113549.1.1.12": "SHA-384 with RSA", "1.2.840.113549.1.1.13": "SHA-512 with RSA", "1.2.840.10045.4.1": "ECDSA with SHA-1",
                                     "1.2.840.10045.4.3.2": "ECDSA with SHA-256", "1.2.840.10045.4.3.3": "ECDSA with SHA-384", "1.2.840.10045.4.3.4": "ECDSA with SHA-512", "1.3.101.112": "Ed25519"]
    private static let extensionLabels = ["2.5.29.14": "Subject key identifier", "2.5.29.15": "Key usage", "2.5.29.17": "Subject alternative names", "2.5.29.18": "Issuer alternative names",
                                          "2.5.29.19": "Basic constraints", "2.5.29.31": "Revocation list", "2.5.29.32": "Certificate policies", "2.5.29.35": "Authority key identifier",
                                          "2.5.29.37": "Extended key usage", "1.3.6.1.5.5.7.1.1": "Authority information access", "2.16.840.1.113730.1.1": "Netscape certificate type",
                                          "2.16.840.1.113730.1.13": "Netscape comment"]

    private static func hex(_ bytes: [UInt8]) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

    /// "1.2.840.10045", from the bytes of an object identifier.
    private static func oid(_ bytes: [UInt8]) -> String {
        var parts: [UInt64] = [], value: UInt64 = 0
        for byte in bytes {
            value = value << 7 | UInt64(byte & 0x7F)
            guard byte & 0x80 == 0 else { continue }
            // The first number holds the first two.
            if parts.isEmpty { let first = min(value / 40, 2); parts = [first, value - first * 40] } else { parts.append(value) }
            value = 0
        }
        return parts.map(String.init).joined(separator: ".")
    }

    private static func publicKey(_ der: Data) -> String? {
        guard let key = SecCertificateCreateWithData(nil, der as CFData).flatMap(SecCertificateCopyKey), let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              let type = attributes[kSecAttrKeyType as String] as? String, let bits = attributes[kSecAttrKeySizeInBits as String] as? Int else { return nil }
        let name = [kSecAttrKeyTypeRSA as String: "RSA", kSecAttrKeyTypeECSECPrimeRandom as String: "EC"][type]
        return name.map { "\($0) \(bits)" }
    }

    /// Every attribute of a DER Name in order, whichever string type it uses.
    private static func fields(_ name: [UInt8]) -> [TLSCertificateSummary.NameField] {
        var outer = Reader(bytes: name), fields: [TLSCertificateSummary.NameField] = []
        guard var sets = outer.enter(0x30) else { return [] }
        while var set = sets.enter(0x31) {
            while var attribute = set.enter(0x30) {
                guard let kind = attribute.content(0x06).map(oid), let tag = attribute.nextTag, let value = attribute.content(tag) else { continue }
                let text = tag == 0x1E ? String(bytes: value, encoding: .utf16BigEndian) : String(bytes: value, encoding: .utf8) ?? String(bytes: value, encoding: .isoLatin1)
                fields.append(.init(label: nameLabels[kind] ?? kind, value: text?.removingControls ?? hex(value)))
            }
        }
        return fields
    }

    private static func extensionNames(_ list: Reader) -> [String] {
        var list = list, names: [String] = []
        while var item = list.enter(0x30) {
            guard let kind = item.content(0x06).map(oid) else { continue }
            names.append((extensionLabels[kind] ?? kind) + (item.content(0x01) == [0xFF] ? " (critical)" : ""))
        }
        return names
    }

    private static func subjectAltNames(_ list: Reader) -> [String] {
        var list = list
        while var item = list.enter(0x30) {
            guard item.content(0x06) == [0x55, 0x1D, 0x11] else { continue }
            if item.nextTag == 0x01 { item.skip() }
            guard let value = item.content(0x04) else { return [] }
            var inner = Reader(bytes: value)
            guard var names = inner.enter(0x30) else { return [] }
            var out: [String] = []
            while let tag = names.nextTag, let content = names.content(tag) {
                switch tag {
                case 0x82: out.append(String(bytes: content, encoding: .utf8) ?? "other:" + hex(content))
                case 0x87: out.append(address(content) ?? "other:" + hex(content))
                case 0x81, 0x86: out.append((tag == 0x81 ? "email:" : "URI:") + (String(bytes: content, encoding: .utf8) ?? hex(content)))
                default: out.append("other:" + hex(content))
                }
            }
            return out
        }
        return []
    }

    private static func address(_ bytes: [UInt8]) -> String? {
        guard bytes.count == 4 || bytes.count == 16 else { return nil }
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(bytes.count == 4 ? AF_INET : AF_INET6, bytes, &text, socklen_t(text.count)) != nil else { return nil }
        return String(cString: text)
    }

    // MARK: DER

    /// Steps through the elements of one DER value.
    private struct Reader {
        let bytes: [UInt8]
        private var position = 0

        init(bytes: [UInt8]) { self.bytes = bytes }

        var nextTag: UInt8? { position < bytes.count ? bytes[position] : nil }

        /// The start, content start and end of the next element, nil when it does not fit in the bytes.
        private func bounds() -> (content: Int, end: Int)? {
            var p = position + 1
            guard p < bytes.count else { return nil }
            var length = Int(bytes[p])
            p += 1
            if length & 0x80 != 0 {
                let count = length & 0x7F
                guard (1...4).contains(count), p + count <= bytes.count else { return nil }
                length = bytes[p..<p + count].reduce(0) { $0 << 8 | Int($1) }
                p += count
            }
            guard length <= bytes.count - p else { return nil }
            return (p, p + length)
        }

        /// The next element's content, moving past it; nil and no move when the tag differs.
        mutating func content(_ tag: UInt8) -> [UInt8]? {
            guard nextTag == tag, let b = bounds() else { return nil }
            position = b.end
            return Array(bytes[b.content..<b.end])
        }

        mutating func enter(_ tag: UInt8) -> Reader? { content(tag).map(Reader.init(bytes:)) }

        /// The next element with its header, moving past it.
        mutating func element(_ tag: UInt8) -> [UInt8]? {
            guard nextTag == tag, let b = bounds() else { return nil }
            defer { position = b.end }
            return Array(bytes[position..<b.end])
        }

        @discardableResult
        mutating func skip() -> Bool {
            guard let b = bounds() else { return false }
            position = b.end
            return true
        }

        /// A UTCTime or GeneralizedTime, moving past it either way.
        mutating func time() -> Date? {
            guard let tag = nextTag, let value = content(tag), tag == 0x17 || tag == 0x18 else { return nil }
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(identifier: "UTC")
            formatter.dateFormat = tag == 0x17 ? "yyMMddHHmmss'Z'" : "yyyyMMddHHmmss'Z'"
            // X.509 reads two-digit years as 1950 to 2049.
            formatter.twoDigitStartDate = Date(timeIntervalSince1970: -631_152_000)
            return formatter.date(from: String(bytes: value, encoding: .ascii) ?? "")
        }
    }
}
