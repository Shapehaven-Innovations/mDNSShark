import CommonCrypto
import CryptoKit
import Foundation

/// Asks an SSH server which login methods it accepts: a key exchange, then one authentication request of method "none", whose refusal
/// lists the methods (RFC 4252, section 5.2). No password or key is ever sent. The server's host key is not verified, so this proves nothing about identity.
/// It holds no connection: the caller passes in what arrived and sends what it returns.
public struct SSHLoginMethods {
    public enum Outcome: Equatable, Sendable {
        /// The methods in the server's order, for example publickey and password.
        case methods([String])
        /// The server let the user in with no authentication at all.
        case noneAccepted
        /// No key exchange, cipher or MAC in common.
        case unsupported
        case failed(String)
    }

    /// What the server said on the way, whatever the outcome.
    public struct Received: Equatable, Sendable {
        public var hostKeyType: String?
        /// As OpenSSH prints it: base64 without padding.
        public var hostKeySHA256: String?
        public var banner: String?
        /// The reason number and the text of a server that ended the connection.
        public var disconnect: String?
        public var extensions: [String: String] = [:]
        /// True when the refusal says that a further method is needed after this one.
        public var partialSuccess = false

        public init() {}

        /// Keeps what one message holds, if it is complete.
        mutating func read(_ payload: [UInt8]) {
            var reader = Reader(payload.dropFirst())
            switch payload.first {
            case 1:
                guard let code = reader.number() else { return }
                disconnect = [String(code), reader.string().map { SSHKexInit.text($0) }].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: ": ")
            case 7:
                _ = reader.number()
                // A flood of names cannot fill memory; what a row keeps is limited below this, and counted.
                while extensions.count < DeviceFact.maxPerDevice, let name = reader.string(), let value = reader.string() { extensions[SSHKexInit.text(name)] = SSHKexInit.text(value) }
            case 31:
                guard let blob = reader.string() else { return }
                var key = Reader(blob[...])
                hostKeyType = key.string().map { SSHKexInit.text($0) }
                hostKeySHA256 = Data(SSHLoginMethods.sha256(blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
            case 51:
                if reader.string() != nil { partialSuccess = reader.byte() == 1 }
            case 53:
                guard let text = reader.string(), (banner?.utf8.count ?? 0) < SSHKexInit.maxBytes else { return }
                banner = (banner ?? "") + SSHKexInit.text(text)
            default: break
            }
        }
    }

    public private(set) var received = Received()

    /// The user name in the request, chosen so the line in the device's log explains itself.
    public static let userName = "mdnsshark"

    private static let version = "SSH-2.0-mDNSShark"
    private static let kexNames = ["curve25519-sha256", "curve25519-sha256@libssh.org"]
    private static let hostKeyNames = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]
    private static let cipherNames = ["aes128-ctr", "aes256-ctr"]
    private static let macNames = ["hmac-sha2-256"]

    private enum Step { case version, kexInit, kexReply, newKeys, service, answer, done }

    private var step = Step.version
    private var buffer: [UInt8] = []
    private var serverVersion = ""
    private var linesBefore = 0
    private var clientKexInit: [UInt8] = []
    private var serverKexInit: [UInt8] = []
    private let key = Curve25519.KeyAgreement.PrivateKey()
    private var cipherToServer = "", cipherFromServer = ""
    private var skipsGuess = false
    private var sendCount: UInt32 = 0, receiveCount: UInt32 = 0
    private var sending: Keys?, receiving: Keys?, pending: Keys?
    /// The first cipher block of the packet that is still arriving, already decrypted.
    private var head: [UInt8]?

    public init() {}

    /// What to send, and the outcome once there is one.
    public mutating func receive(_ data: Data) -> (send: Data, outcome: Outcome?) {
        guard step != .done else { return (Data(), nil) }
        buffer += data
        var out: [UInt8] = []
        // Other lines may come before the version line; a loop, so a flood of them cannot fill the stack.
        while step == .version {
            guard let end = buffer.firstIndex(of: 0x0A) else { return (Data(), buffer.count > 8_192 ? finish(.failed("No SSH version line")) : nil) }
            let line = String(bytes: buffer[..<end], encoding: .utf8)?.trimmingCharacters(in: .newlines) ?? ""
            buffer = Array(buffer[(end + 1)...])
            linesBefore += 1
            guard linesBefore <= 1_024 else { return (Data(), finish(.failed("No SSH version line"))) }
            guard line.hasPrefix("SSH-") else { continue }
            guard line.hasPrefix("SSH-2.0-") || line.hasPrefix("SSH-1.99-") else { return (Data(), finish(.unsupported)) }
            serverVersion = line
            clientKexInit = kexInit()
            out += Array((Self.version + "\r\n").utf8) + packet(clientKexInit)
            step = .kexInit
        }
        while true {
            switch nextPacket() {
            case .more: return (Data(out), nil)
            case .broken: return (Data(out), finish(.failed("Unreadable SSH packet")))
            case .payload(let payload):
                if let outcome = handle(payload, &out) { return (Data(out), finish(outcome)) }
            }
        }
    }

    private mutating func finish(_ outcome: Outcome) -> Outcome { step = .done; return outcome }

    // MARK: - Messages

    private mutating func handle(_ payload: [UInt8], _ out: inout [UInt8]) -> Outcome? {
        guard let type = payload.first else { return .failed("Unreadable SSH packet") }
        // The reply to a wrong guess is not ours.
        if !(step == .kexReply && skipsGuess) { received.read(payload) }
        // Ignore, unimplemented, debug and extension info may come at any time.
        if [2, 3, 4, 7].contains(type) { return nil }
        if type == 1 { return .failed("The server ended the connection") }
        switch (step, type) {
        case (.kexInit, 20):
            serverKexInit = payload
            guard choose(payload) else { return .unsupported }
            out += packet([30] + Self.string(Array(key.publicKey.rawRepresentation)))
            step = .kexReply
        case (.kexReply, _) where skipsGuess:
            skipsGuess = false
        case (.kexReply, 31):
            var reader = Reader(payload.dropFirst())
            guard let hostKey = reader.string(), let point = reader.string(), let peer = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: point),
                  let secret = try? key.sharedSecretFromKeyAgreement(with: peer) else { return .failed("Unreadable key exchange") }
            let shared = Self.mpint(secret.withUnsafeBytes { Array($0) })
            let hash = Self.sha256(Self.string(Array(Self.version.utf8)) + Self.string(Array(serverVersion.utf8)) + Self.string(clientKexInit)
                + Self.string(serverKexInit) + Self.string(hostKey) + Self.string(Array(key.publicKey.rawRepresentation)) + Self.string(point) + shared)
            out += packet([21])
            guard let toServer = Keys(cipherToServer, shared, hash, letters: "ACE"), let fromServer = Keys(cipherFromServer, shared, hash, letters: "BDF") else { return .unsupported }
            (sending, pending) = (toServer, fromServer)
            step = .newKeys
        case (.newKeys, 21):
            receiving = pending
            out += packet([5] + Self.string(Array("ssh-userauth".utf8)))
            step = .service
        case (.service, 6):
            out += packet([50] + Self.string(Array(Self.userName.utf8)) + Self.string(Array("ssh-connection".utf8)) + Self.string(Array("none".utf8)))
            step = .answer
        case (.answer, 53): return nil
        case (.answer, 52): return .noneAccepted
        case (.answer, 51):
            var reader = Reader(payload.dropFirst())
            guard let list = reader.string(), let text = String(bytes: list, encoding: .utf8) else { return .failed("Unreadable answer") }
            return .methods(text.split(separator: ",").map(String.init))
        default: return .failed("Unexpected SSH message \(type)")
        }
        return nil
    }

    private func kexInit() -> [UInt8] {
        // The last name asks for the extension list (RFC 8308); it is never chosen.
        let lists = [Self.kexNames + ["ext-info-c"], Self.hostKeyNames, Self.cipherNames, Self.cipherNames, Self.macNames, Self.macNames, ["none"], ["none"], [], []]
        return [20] + (0..<16).map { _ in UInt8.random(in: 0...255) } + lists.flatMap { Self.string(Array($0.joined(separator: ",").utf8)) } + [0, 0, 0, 0, 0]
    }

    /// Picks the first of ours the server has too, as RFC 4253 says; false when a list has nothing in common.
    private mutating func choose(_ payload: [UInt8]) -> Bool {
        var reader = Reader(payload.dropFirst(17))
        var lists: [[String]] = []
        for _ in 0..<10 {
            guard let list = reader.string(), let text = String(bytes: list, encoding: .utf8) else { return false }
            lists.append(text.split(separator: ",").map(String.init))
        }
        func common(_ ours: [String], _ index: Int) -> String? { ours.first(where: lists[index].contains) }
        guard let kex = common(Self.kexNames, 0), let hostKey = common(Self.hostKeyNames, 1), let to = common(Self.cipherNames, 2),
              let from = common(Self.cipherNames, 3), common(Self.macNames, 4) != nil, common(Self.macNames, 5) != nil,
              common(["none"], 6) != nil, common(["none"], 7) != nil else { return false }
        (cipherToServer, cipherFromServer) = (to, from)
        // A server that guessed another exchange has already sent a message that must be dropped.
        skipsGuess = reader.byte() == 1 && (lists[0].first != kex || lists[1].first != hostKey)
        return true
    }

    // MARK: - Packets

    private enum Next { case more, broken, payload([UInt8]) }

    private mutating func packet(_ payload: [UInt8]) -> [UInt8] {
        let block = sending == nil ? 8 : 16
        var padding = block - (payload.count + 5) % block
        if padding < 4 { padding += block }
        let plain = Self.number(payload.count + padding + 1) + [UInt8(padding)] + payload + (0..<padding).map { _ in UInt8.random(in: 0...255) }
        defer { sendCount &+= 1 }
        guard let sending else { return plain }
        return sending.crypt(plain) + sending.mac(sendCount, plain)
    }

    private mutating func nextPacket() -> Next {
        let block = receiving == nil ? 8 : 16, macLength = receiving == nil ? 0 : 32
        if head == nil {
            guard buffer.count >= block else { return .more }
            let first = Array(buffer.prefix(block))
            buffer.removeFirst(block)
            head = receiving?.crypt(first) ?? first
        }
        guard let start = head else { return .more }
        let length = Int(start[0]) << 24 | Int(start[1]) << 16 | Int(start[2]) << 8 | Int(start[3])
        guard length >= 2, length <= SSHKexInit.maxBytes, (length + 4) % block == 0, length + 4 >= block else { return .broken }
        let rest = length + 4 - block
        guard buffer.count >= rest + macLength else { return .more }
        let body = Array(buffer.prefix(rest)), tag = Array(buffer[rest..<(rest + macLength)])
        buffer.removeFirst(rest + macLength)
        head = nil
        let plain = start + (receiving?.crypt(body) ?? body)
        if let receiving, receiving.mac(receiveCount, plain) != tag { return .broken }
        receiveCount &+= 1
        let padding = Int(plain[4])
        guard length - padding - 1 > 0 else { return .broken }
        return .payload(Array(plain[5..<(4 + length - padding)]))
    }

    /// One direction's cipher stream and MAC key.
    private final class Keys {
        private var cryptor: CCCryptorRef?
        private let macKey: SymmetricKey

        init?(_ cipher: String, _ shared: [UInt8], _ hash: [UInt8], letters: String) {
            let marks = Array(letters.utf8)
            // The first exchange's hash is also the session id.
            func derive(_ mark: UInt8, _ count: Int) -> [UInt8] { Array(SSHLoginMethods.sha256(shared + hash + [mark] + hash).prefix(count)) }
            macKey = SymmetricKey(data: derive(marks[2], 32))
            let iv = derive(marks[0], 16), key = derive(marks[1], cipher == "aes256-ctr" ? 32 : 16)
            guard CCCryptorCreateWithMode(CCOperation(kCCEncrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding), iv, key, key.count,
                                          nil, 0, 0, CCModeOptions(kCCModeOptionCTR_BE), &cryptor) == kCCSuccess else { return nil }
        }

        deinit { CCCryptorRelease(cryptor) }

        func crypt(_ bytes: [UInt8]) -> [UInt8] {
            guard !bytes.isEmpty else { return [] }
            var out = [UInt8](repeating: 0, count: bytes.count), moved = 0
            CCCryptorUpdate(cryptor, bytes, bytes.count, &out, out.count, &moved)
            return out
        }

        func mac(_ count: UInt32, _ plain: [UInt8]) -> [UInt8] {
            Array(HMAC<SHA256>.authenticationCode(for: SSHLoginMethods.number(Int(count)) + plain, using: macKey))
        }
    }

    private struct Reader {
        private var rest: ArraySlice<UInt8>
        init(_ bytes: ArraySlice<UInt8>) { rest = bytes }

        mutating func byte() -> UInt8? { rest.popFirst() }

        mutating func number() -> Int? {
            guard rest.count >= 4 else { return nil }
            defer { rest = rest.dropFirst(4) }
            return rest.prefix(4).reduce(0) { $0 << 8 | Int($1) }
        }

        mutating func string() -> [UInt8]? {
            guard let length = number(), length <= rest.count else { return nil }
            defer { rest = rest.dropFirst(length) }
            return Array(rest.prefix(length))
        }
    }

    fileprivate static func sha256(_ bytes: [UInt8]) -> [UInt8] { Array(SHA256.hash(data: bytes)) }
    fileprivate static func number(_ n: Int) -> [UInt8] { [UInt8(n >> 24 & 255), UInt8(n >> 16 & 255), UInt8(n >> 8 & 255), UInt8(n & 255)] }
    private static func string(_ bytes: [UInt8]) -> [UInt8] { number(bytes.count) + bytes }

    /// A positive multiple-precision integer: no leading zeros, and one zero byte when the top bit is set.
    static func mpint(_ bytes: [UInt8]) -> [UInt8] {
        let trimmed = Array(bytes.drop { $0 == 0 })
        return string((trimmed.first ?? 0) & 0x80 != 0 ? [0] + trimmed : trimmed)
    }
}
