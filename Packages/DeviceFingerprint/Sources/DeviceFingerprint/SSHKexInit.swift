import Foundation

/// The algorithm lists an SSH server sends in the clear right after its version line (RFC 4253, SSH_MSG_KEXINIT). Reading them needs no login.
public struct SSHKexInit: Equatable, Sendable {
    /// What this app sends so a server that waits for the client's version line answers.
    public static let clientVersionLine = Data("SSH-2.0-mDNSShark\r\n".utf8)
    /// RFC 4253 lets a server send this much in one packet; nothing longer is read.
    public static let maxBytes = 35_000

    /// The text lines before the version line.
    public let preamble: [String]
    public let versionLine: String
    public let keyExchange: [String]
    public let hostKeys: [String]
    public let ciphersToServer: [String], ciphersToClient: [String]
    public let macsToServer: [String], macsToClient: [String]
    public let compression: [String], compressionToClient: [String]
    /// Both directions, each name once.
    public let languages: [String]
    /// True when the server sends its guess of the next message at once.
    public let firstPacketFollows: Bool

    /// Both directions, each name once.
    public var ciphers: [String] { Self.union(ciphersToServer, ciphersToClient) }
    public var macs: [String] { Self.union(macsToServer, macsToClient) }

    /// The server's version line, which other text lines may precede.
    public static func versionLine(in data: Data) -> String? { splitVersion(Array(data.prefix(maxBytes)))?.line }

    /// The text lines before the version line, none when that line is missing.
    public static func preamble(in data: Data) -> [String] { splitVersion(Array(data.prefix(maxBytes)))?.before ?? [] }

    /// Nil until the whole packet is there, and for anything that is not a well-formed KEXINIT.
    public static func parse(_ data: Data) -> SSHKexInit? {
        let bytes = Array(data.prefix(maxBytes))
        guard let (before, line, start) = splitVersion(bytes), bytes.count >= start + 6 else { return nil }
        let length = number(bytes, at: start), padding = Int(bytes[start + 4])
        // Type byte, 16 byte cookie, ten lists, one flag and a reserved number.
        guard length <= maxBytes, bytes.count >= start + 4 + length, length > padding + 1, bytes[start + 5] == 20 else { return nil }
        let end = start + 4 + length - padding
        var at = start + 6 + 16
        func list() -> [String]? {
            guard at + 4 <= end else { return nil }
            let size = number(bytes, at: at)
            guard size <= end - at - 4 else { return nil }
            guard let text = String(bytes: bytes[(at + 4)..<(at + 4 + size)], encoding: .utf8) else { return nil }
            at += 4 + size
            return text.isEmpty ? [] : text.components(separatedBy: ",")
        }
        guard let kex = list(), let hostKeys = list(), let cipherOut = list(), let cipherIn = list(), let macOut = list(), let macIn = list(),
              let compressionOut = list(), let compressionIn = list() else { return nil }
        // A server that leaves out the rest still named its algorithms.
        let languagesOut = list(), languagesIn = languagesOut == nil ? nil : list()
        return SSHKexInit(preamble: before, versionLine: line, keyExchange: kex, hostKeys: hostKeys, ciphersToServer: cipherOut, ciphersToClient: cipherIn,
                          macsToServer: macOut, macsToClient: macIn, compression: compressionOut, compressionToClient: compressionIn,
                          languages: union(languagesOut ?? [], languagesIn ?? []), firstPacketFollows: languagesIn != nil && at < end && bytes[at] != 0)
    }

    /// Names that rely on SHA-1, MD5, CBC, RC4, 3DES or DSA, or on nothing at all, in the server's order.
    public static func legacy(in names: [String]) -> [String] {
        names.filter { name in
            let name = name.lowercased()
            return ["sha1", "md5", "-cbc", "arcfour", "3des", "ripemd"].contains { name.contains($0) }
                || ["none", "ssh-rsa", "ssh-dss", "ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com"].contains(name)
        }
    }

    private static func union(_ a: [String], _ b: [String]) -> [String] { a + b.filter { !a.contains($0) } }

    private static func number(_ b: [UInt8], at i: Int) -> Int { Int(b[i]) << 24 | Int(b[i + 1]) << 16 | Int(b[i + 2]) << 8 | Int(b[i + 3]) }

    private static func splitVersion(_ bytes: [UInt8]) -> (before: [String], line: String, next: Int)? {
        var start = 0, before: [String] = []
        while let end = bytes[start...].firstIndex(of: 0x0A) {
            if let line = version(bytes[start..<end]) { return (before, line, end + 1) }
            before.append(text(bytes[start..<end]).trimmingCharacters(in: .whitespacesAndNewlines))
            if before.last?.isEmpty == true { before.removeLast() }
            start = end + 1
        }
        return nil
    }

    /// The bytes as text, as hex when they are not text.
    static func text(_ bytes: some Collection<UInt8>) -> String { String(bytes: bytes, encoding: .utf8) ?? HTTPBannerParser.hex(Data(bytes)) }

    /// The text of a line that names the server, nil for any other.
    fileprivate static func version(_ line: ArraySlice<UInt8>) -> String? {
        guard line.drop(while: { $0 <= 0x20 }).starts(with: Array("SSH-".utf8)) else { return nil }
        return String(bytes: line, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

/// Collects what an SSH server says until its algorithm lists are complete. Each line is looked at once, however small the pieces are.
public struct SSHReplyReader: Sendable {
    public private(set) var data = Data()
    public private(set) var versionLine: String?
    public private(set) var algorithms: SSHKexInit?
    /// How many bytes were looked at for the version line.
    private(set) var examinedBytes = 0
    private var lineStart = 0, searchAt = 0
    private var hasParsed = false

    public init() {}

    /// True when there is nothing more to wait for.
    public mutating func add(_ chunk: Data) -> Bool {
        data.append(chunk.prefix(SSHKexInit.maxBytes - data.count))
        while versionLine == nil, searchAt < data.count {
            let at = searchAt
            searchAt += 1
            examinedBytes += 1
            guard data[at] == 0x0A else { continue }
            versionLine = SSHKexInit.version(ArraySlice(data[lineStart..<at]))
            lineStart = searchAt
        }
        // The packet after the line starts with its length.
        if versionLine != nil, !hasParsed, data.count >= lineStart + 4 {
            let length = data[lineStart..<lineStart + 4].reduce(0) { $0 << 8 | Int($1) }
            if data.count >= lineStart + 4 + length {
                hasParsed = true
                algorithms = SSHKexInit.parse(data)
            }
        }
        return algorithms != nil || data.count == SSHKexInit.maxBytes
    }

    /// Why the algorithm lists are missing, nil when they came, when nothing came, or when a port that never named itself hung up.
    public func incomplete(_ end: HTTPReplyReader.End) -> String? {
        guard !data.isEmpty, algorithms == nil else { return nil }
        if data.count == SSHKexInit.maxBytes { return "Cut at \(DeviceFact.grouped(SSHKexInit.maxBytes)) bytes" }
        if end == .timedOut { return "Ended at the timeout" }
        return versionLine == nil ? nil : "Closed early"
    }
}
