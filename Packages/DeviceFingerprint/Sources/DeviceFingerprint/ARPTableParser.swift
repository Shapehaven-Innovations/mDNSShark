import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// One neighbor entry read from the kernel's IPv4 ARP or IPv6 neighbor table via the
/// `PF_ROUTE`/`NET_RT_FLAGS` sysctl (the same table `arp -a` and
/// `netstat -rn` walk). Real link-layer addresses are only non-nil on
/// iOS 27+ with the undocumented `com.apple.developer.networking.topology-observation`
/// entitlement; see todo.md item 4. On iOS 18-26, or without the
/// entitlement, the kernel still returns an entry per neighbor but zeroes
/// the link-layer bytes, so `macAddress` comes back nil and callers fall
/// through to the existing NetBIOS/vendor-discovery MAC sources unchanged.
public struct ARPTableEntry: Equatable, Sendable {
    public let ipAddress: String
    public let macAddress: String?
    /// `rmx_expire` in calendar seconds since 1970, 0 when the entry has none (static) or the kernel reported none.
    public let expires: Int32
    /// True when the kernel holds a 6-byte link-layer address, also when it hides the bytes. An entry still waiting for a reply has none.
    public let hasLinkAddress: Bool
    /// The interface the neighbor is on, 0 when unknown.
    public let interfaceIndex: Int
    /// `sdl_type` of the link-layer address, 6 for Ethernet and Wi-Fi.
    public let linkType: UInt8
    /// The entry's `RTF_*` route flags.
    public let flags: Int32

    public init(ipAddress: String, macAddress: String?, expires: Int32 = 0, hasLinkAddress: Bool? = nil, interfaceIndex: Int = 0,
                linkType: UInt8 = 6, flags: Int32 = 0) {
        self.ipAddress = ipAddress
        self.macAddress = macAddress
        self.expires = expires
        self.hasLinkAddress = hasLinkAddress ?? (macAddress != nil)
        self.interfaceIndex = interfaceIndex
        self.linkType = linkType
        self.flags = flags
    }

    /// REJECT, STATIC, LOCAL, BROADCAST and MULTICAST: entries the kernel made itself or gave up on.
    private static let notFromAReply: Int32 = 0x8 | 0x800 | 0x200000 | 0x400000 | 0x800000

    /// True when the neighbor answered ARP no earlier than `window` seconds before `scanStart`.
    /// The kernel does not ask again within about two minutes of an answer, so a present device can carry an older time.
    public func provesReply(since scanStart: Date, maxAge: Int, window: TimeInterval = 180) -> Bool {
        hasLinkAddress && flags & Self.notFromAReply == 0 && expires > 0
            && Double(expires) - Double(maxAge) >= scanStart.timeIntervalSince1970 - window
    }

    /// Kernel default for `net.link.ether.inet.max_age`, in seconds.
    public static let defaultMaxAge = 1200

    /// The system's ARP entry lifetime, or the default when the sandbox refuses the read.
    public static func systemMaxAge() -> Int {
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctlbyname("net.link.ether.inet.max_age", &value, &size, nil, 0) == 0, value > 0 else { return defaultMaxAge }
        return Int(value)
    }

    /// True when the entry was refreshed at or after five seconds before `scanStart`: its expiry minus the entry lifetime.
    public func isFresh(since scanStart: Date, maxAge: Int) -> Bool {
        expires > 0 && Double(expires) - Double(maxAge) >= scanStart.timeIntervalSince1970 - 5
    }
}

/// What one read of the ARP table says about one IPv4 address.
public enum ARPLookup: Equatable, Sendable {
    /// The entry carries a real MAC.
    case resolved(String)
    /// No MAC for this address yet, while other entries show theirs (or the table is empty), so one may still appear.
    case missing
    /// Every entry hides its MAC (the sandbox zeroes them without the entitlement), so waiting cannot reveal one.
    case hidden

    public var mac: String? {
        if case .resolved(let mac) = self { return mac }
        return nil
    }

    public static func state(forIP ip: String, in entries: [ARPTableEntry]) -> ARPLookup {
        if let mac = entries.first(where: { $0.ipAddress == ip })?.macAddress { return .resolved(mac) }
        if entries.isEmpty || entries.contains(where: { $0.macAddress != nil }) { return .missing }
        return .hidden
    }
}

/// Decodes the raw buffer a `NET_RT_FLAGS`/`RTF_LLINFO` routing-socket
/// sysctl returns. Pure and synchronous so it can be exercised with
/// synthetic buffers in tests; the actual `sysctl(2)` call lives in
/// `ARPTableReader`.
///
/// Deliberately does NOT reference the real `rt_msghdr`/`sockaddr_inarp`
/// C types or their `RTF_LLINFO`/`RTAX_*`/`RTA_*` constants, even though
/// `<net/route.h>` (and therefore the actual kernel wire format) is
/// identical across every Darwin platform: the iOS SDK's module map hides
/// those declarations from Swift (confirmed by typechecking against
/// `-sdk iphonesimulator`: `rt_msghdr`/`sockaddr_inarp` and the route
/// constants fail to resolve there, while `sockaddr_dl`/`AF_LINK`/
/// `CTL_NET`/`PF_ROUTE`/`NET_RT_FLAGS` do not), so code that imports the
/// real types builds fine on macOS (where this package's tests run) but
/// fails to compile for the iOS app target. The offsets/sizes below were
/// captured with `MemoryLayout<rt_msghdr>.offset(of:)` against the real
/// macOS-SDK struct rather than guessed, then hand-encoded here so the
/// same byte-level logic compiles on both platforms.
public enum ARPTableParser {
    /// `struct rt_msghdr { u_short rtm_msglen; u_char rtm_version; u_char
    /// rtm_type; u_short rtm_index; int rtm_flags; int rtm_addrs; ... }`
    /// puts `rtm_flags`/`rtm_addrs` at offsets 8/12 (2 bytes of padding
    /// before the first 4-byte-aligned `int` field), and the whole header
    /// (through the trailing `rt_metrics`) is 92 bytes.
    private static let headerSize = 92
    private static let rtmMsglenOffset = 0
    private static let rtmIndexOffset = 4
    private static let rtmFlagsOffset = 8
    private static let rtmAddrsOffset = 12
    /// `rt_metrics.rmx_expire` (an `Int32` after `rmx_locks`, `rmx_mtu` and `rmx_hopcount`) sits 48 bytes into the message.
    private static let rmxExpireOffset = 48
    /// `RTF_LLINFO` (0x400). Not `private`: `ARPTableReader` needs the same
    /// value for the sysctl MIB itself, and it's hidden from the iOS SDK
    /// the same way the other route constants above are.
    static let rtfLLINFO: Int32 = 0x400
    private static let rtaxDST = 0
    private static let rtaxGATEWAY = 1
    private static let rtaDST: Int32 = 1 << 0
    private static let rtaGATEWAY: Int32 = 1 << 1

    /// Rounds a `sockaddr`'s `sa_len` up to the routing socket's 4-byte
    /// address alignment (`ROUNDUP` in BSD's route.c / arp.c): each
    /// address packed after an `rt_msghdr` consumes this many bytes
    /// regardless of its own reported length.
    static func roundedLength(_ len: Int) -> Int {
        len > 0 ? ((len - 1) | (MemoryLayout<UInt32>.size - 1)) + 1 : MemoryLayout<UInt32>.size
    }

    public static func parse(_ data: Data) -> [ARPTableEntry] {
        let bytes = [UInt8](data)
        var entries: [ARPTableEntry] = []
        var offset = 0

        while offset + headerSize <= bytes.count {
            let msgLen = Int(readUInt16(bytes, at: offset + rtmMsglenOffset))
            guard msgLen > 0, offset + msgLen <= bytes.count else { break }
            defer { offset += msgLen }

            let flags = readInt32(bytes, at: offset + rtmFlagsOffset)
            guard flags & rtfLLINFO != 0 else { continue }
            let addrs = readInt32(bytes, at: offset + rtmAddrsOffset)

            var addrOffset = offset + headerSize
            let msgEnd = offset + msgLen
            var ip: String?
            var mac: String?
            var link: (type: UInt8, hasAddress: Bool) = (0, false)
            let interfaceIndex = Int(readUInt16(bytes, at: offset + rtmIndexOffset))

            for index in 0..<8 where addrOffset < msgEnd {
                let bit: Int32 = 1 << Int32(index)
                guard addrs & bit != 0 else { continue }
                let saLen = Int(bytes[addrOffset])
                let consumed = roundedLength(saLen == 0 ? MemoryLayout<Int>.size : saLen)
                guard addrOffset + consumed <= msgEnd else { break }

                if index == rtaxDST {
                    ip = readIP(bytes, at: addrOffset, length: saLen, interfaceIndex: interfaceIndex)
                } else if index == rtaxGATEWAY {
                    mac = readLinkLayerMAC(bytes, at: addrOffset, length: saLen)
                    link = readLink(bytes, at: addrOffset, length: saLen)
                }
                addrOffset += consumed
            }

            if let ip {
                entries.append(ARPTableEntry(ipAddress: ip, macAddress: mac, expires: readInt32(bytes, at: offset + rmxExpireOffset),
                                             hasLinkAddress: link.hasAddress, interfaceIndex: interfaceIndex, linkType: link.type, flags: flags))
            }
        }

        return entries
    }

    private static func readUInt16(_ bytes: [UInt8], at offset: Int) -> UInt16 {
        UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
    }

    private static func readInt32(_ bytes: [UInt8], at offset: Int) -> Int32 {
        Int32(bitPattern: UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24))
    }

    private static func readIP(_ bytes: [UInt8], at offset: Int, length: Int, interfaceIndex: Int) -> String? {
        guard offset + 2 <= bytes.count else { return nil }
        return bytes[offset + 1] == UInt8(AF_INET6) ? readIPv6(bytes, at: offset, length: length, interfaceIndex: interfaceIndex) : readIPv4(bytes, at: offset)
    }

    /// `sockaddr_in6`: the address is the 16 bytes at offset 8, the scope the 4 bytes at 24. The kernel can also write the
    /// scope into bytes 2 and 3 of a link-local address; it is taken out there and named after "%", as the system prints it.
    private static func readIPv6(_ bytes: [UInt8], at offset: Int, length: Int, interfaceIndex: Int) -> String? {
        guard length >= 28, offset + 28 <= bytes.count else { return nil }
        var address = Array(bytes[offset + 8..<offset + 24])
        var zone = ""
        let isLinkLocal = address[0] == 0xFE && address[1] & 0xC0 == 0x80, isLinkMulticast = address[0] == 0xFF && address[1] & 0xF == 2
        if isLinkLocal || isLinkMulticast {
            let embedded = UInt32(address[2]) << 8 | UInt32(address[3]), scope = UInt32(bitPattern: readInt32(bytes, at: offset + 24))
            (address[2], address[3]) = (0, 0)
            let index = scope > 0 ? scope : embedded > 0 ? embedded : UInt32(interfaceIndex)
            var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
            if index > 0 { zone = "%" + (if_indextoname(index, &name) != nil ? String(cString: name) : String(index)) }
        }
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, address, &text, socklen_t(text.count)) != nil else { return nil }
        return String(cString: text) + zone
    }

    /// `sdl_type`, and whether `sdl_alen` says a 6-byte address is held.
    private static func readLink(_ bytes: [UInt8], at offset: Int, length: Int) -> (type: UInt8, hasAddress: Bool) {
        guard length >= 8, offset + length <= bytes.count, bytes[offset + 1] == UInt8(AF_LINK) else { return (0, false) }
        return (bytes[offset + 4], bytes[offset + 6] == 6)
    }

    /// `sockaddr_inarp` shares `sockaddr_in`'s layout for its first fields
    /// (`sin_len`, `sin_family`, `sin_port`, `sin_addr`), so the IPv4 address
    /// is always the 4 bytes starting at offset 4.
    private static func readIPv4(_ bytes: [UInt8], at offset: Int) -> String? {
        guard offset + 8 <= bytes.count else { return nil }
        let o = offset + 4
        return "\(bytes[o]).\(bytes[o + 1]).\(bytes[o + 2]).\(bytes[o + 3])"
    }

    /// iOS also hides an address by returning this fixed one, the same for every device.
    private static let hiddenMAC: [UInt8] = [2, 0, 0, 0, 0, 0]

    /// `sockaddr_dl`'s fixed header is 8 bytes (`sdl_len`, `sdl_family`,
    /// `sdl_index`, `sdl_type`, `sdl_nlen`, `sdl_alen`, `sdl_slen`),
    /// followed by `sdl_data`: the interface name (`sdl_nlen` bytes) then
    /// the link-layer address (`sdl_alen` bytes). Only 6-byte (Ethernet)
    /// addresses are decoded; an all-zero address (the pre-iOS27 sandboxed
    /// case) is treated as unresolved. Unlike `rt_msghdr`/`sockaddr_inarp`,
    /// `sockaddr_dl` and `AF_LINK` ARE visible on the iOS SDK, but this
    /// still reads raw bytes rather than the mapped struct to stay
    /// consistent with the rest of this parser.
    private static func readLinkLayerMAC(_ bytes: [UInt8], at offset: Int, length: Int) -> String? {
        guard length >= 8, offset + length <= bytes.count else { return nil }
        let family = bytes[offset + 1]
        guard family == UInt8(AF_LINK) else { return nil }
        // sockaddr_dl: sdl_len(0) sdl_family(1) sdl_index(2-3) sdl_type(4)
        // sdl_nlen(5) sdl_alen(6) sdl_slen(7) sdl_data(8...).
        let nlen = Int(bytes[offset + 5])
        let alen = Int(bytes[offset + 6])
        guard alen == 6 else { return nil }
        let macStart = offset + 8 + nlen
        guard macStart + 6 <= bytes.count, macStart + 6 <= offset + length else { return nil }
        let macBytes = bytes[macStart..<macStart + 6]
        guard macBytes.contains(where: { $0 != 0 }), Array(macBytes) != hiddenMAC else { return nil }
        return macBytes.map { String(format: "%02x", $0) }.joined(separator: ":")
    }
}
