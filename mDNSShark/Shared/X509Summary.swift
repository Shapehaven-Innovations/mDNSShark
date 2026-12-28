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
        guard tbs.skip(), tbs.skip(), let issuer = tbs.element(0x30), var validity = tbs.enter(0x30),
              let subject = tbs.element(0x30) else { return nil }
        let notBefore = validity.time(), notAfter = validity.time()
        tbs.skip()
        var sans: [String] = []
        while let tag = tbs.nextTag {
            if tag == 0xA3, var wrapper = tbs.enter(0xA3), let extensions = wrapper.enter(0x30) { sans = subjectAltNames(extensions) } else if !tbs.skip() { break }
        }
        return TLSCertificateSummary(
            subjectCN: commonName(subject)?.removingControls, issuerCN: commonName(issuer)?.removingControls,
            sans: sans.map(\.removingControls), notBefore: notBefore, notAfter: notAfter,
            sha256: SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined(),
            isSelfSigned: subject == issuer, verifiedBySystem: verifiedBySystem)
    }

    static func make(_ certificate: SecCertificate, verifiedBySystem: Bool? = nil) -> TLSCertificateSummary? {
        make(der: SecCertificateCopyData(certificate) as Data, verifiedBySystem: verifiedBySystem)
    }

    // MARK: fields

    /// The first CN of a DER Name, whichever string type it uses.
    private static func commonName(_ name: [UInt8]) -> String? {
        var outer = Reader(bytes: name)
        guard var sets = outer.enter(0x30) else { return nil }
        while var set = sets.enter(0x31) {
            while var attribute = set.enter(0x30) {
                guard attribute.content(0x06) == [0x55, 0x04, 0x03], let tag = attribute.nextTag, let value = attribute.content(tag) else { continue }
                switch tag {
                case 0x1E: return String(bytes: value, encoding: .utf16BigEndian)
                default: return String(bytes: value, encoding: .utf8) ?? String(bytes: value, encoding: .isoLatin1)
                }
            }
        }
        return nil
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
                case 0x82: if let name = String(bytes: content, encoding: .utf8) { out.append(name) }
                case 0x87: if let address = address(content) { out.append(address) }
                default: break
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
