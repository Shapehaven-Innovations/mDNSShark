import XCTest
import Darwin
@testable import DeviceFingerprint

final class ARPTableParserTests: XCTestCase {
    // MARK: - Fixture construction
    //
    // Mirrors the real buffer `sysctl(CTL_NET, PF_ROUTE, 0, AF_INET,
    // NET_RT_FLAGS, RTF_LLINFO)` returns: a concatenation of one
    // `rt_msghdr` + address structs per ARP entry (the same shape `arp -a`
    // and `netstat -rn` decode). Built from the real Darwin-imported
    // structs (not hand-rolled offsets) so a layout mismatch here would
    // also break the production sysctl call, not just this fixture.

    private func roundedUp(_ len: Int) -> Int {
        len > 0 ? ((len - 1) | (MemoryLayout<UInt32>.size - 1)) + 1 : MemoryLayout<UInt32>.size
    }

    /// One synthetic ARP entry: `rt_msghdr` + `sockaddr_inarp` (RTA_DST,
    /// the neighbor's IPv4) + `sockaddr_dl` (RTA_GATEWAY, its link-layer
    /// address). `mac` nil or all-zero bytes simulates the iOS 18-26
    /// sandbox-zeroed case; a real 6-byte address simulates iOS 27+ with
    /// the entitlement granted.
    private func makeEntry(ip: (UInt8, UInt8, UInt8, UInt8), mac: [UInt8]?, llinfo: Bool = true) -> [UInt8] {
        var dst = sockaddr_inarp()
        dst.sin_len = UInt8(MemoryLayout<sockaddr_inarp>.size)
        dst.sin_family = sa_family_t(AF_INET)
        dst.sin_addr = in_addr(s_addr: UInt32(ip.0) | (UInt32(ip.1) << 8) | (UInt32(ip.2) << 16) | (UInt32(ip.3) << 24))
        let dstBytes = withUnsafeBytes(of: &dst) { Array($0) }

        let ifname: [UInt8] = Array("en0".utf8)
        let alen = mac?.count ?? 0
        var gatewayBytes: [UInt8] = [
            UInt8(8 + ifname.count + alen), // sdl_len
            UInt8(AF_LINK),                 // sdl_family
            0x00, 0x00,                     // sdl_index (u_short)
            6,                               // sdl_type (IFT_ETHER)
            UInt8(ifname.count),            // sdl_nlen
            UInt8(alen),                    // sdl_alen
            0                                // sdl_slen
        ]
        gatewayBytes += ifname
        gatewayBytes += mac ?? []
        while gatewayBytes.count < roundedUp(gatewayBytes.count) { gatewayBytes.append(0) }

        let addrsPadded = roundedUp(dstBytes.count) + gatewayBytes.count
        let headerSize = MemoryLayout<rt_msghdr>.size
        var header = rt_msghdr()
        header.rtm_msglen = UInt16(headerSize + addrsPadded)
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_GET)
        header.rtm_flags = llinfo ? Int32(RTF_LLINFO) : 0
        header.rtm_addrs = Int32(RTA_DST) | Int32(RTA_GATEWAY)
        let headerBytes = withUnsafeBytes(of: &header) { Array($0) }

        var out = headerBytes
        out += dstBytes
        while out.count < headerSize + roundedUp(dstBytes.count) { out.append(0) }
        out += gatewayBytes
        return out
    }

    // MARK: - roundedLength

    func test_roundedLength_roundsUpTo4ByteBoundary() {
        XCTAssertEqual(ARPTableParser.roundedLength(16), 16)
        XCTAssertEqual(ARPTableParser.roundedLength(17), 20)
        XCTAssertEqual(ARPTableParser.roundedLength(1), 4)
        XCTAssertEqual(ARPTableParser.roundedLength(0), 4)
    }

    // MARK: - parse

    func test_parse_resolvedEntry_decodesIPAndMAC() {
        let buffer = makeEntry(ip: (192, 168, 1, 1), mac: [0xAC, 0x22, 0x0B, 0x11, 0x22, 0x33])
        let entries = ARPTableParser.parse(Data(buffer))
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries[0].ipAddress, "192.168.1.1")
        XCTAssertEqual(entries[0].macAddress, "ac:22:0b:11:22:33")
    }

    func test_parse_zeroedMAC_simulatingPreiOS27Sandbox_macAddressIsNil() {
        let buffer = makeEntry(ip: (192, 168, 1, 2), mac: [0, 0, 0, 0, 0, 0])
        let entries = ARPTableParser.parse(Data(buffer))
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries[0].ipAddress, "192.168.1.2")
        XCTAssertNil(entries[0].macAddress)
    }

    func test_parse_placeholderMAC_isHidden() {
        let hidden = makeEntry(ip: (192, 168, 1, 1), mac: [2, 0, 0, 0, 0, 0]) + makeEntry(ip: (192, 168, 1, 2), mac: [2, 0, 0, 0, 0, 0])
        let entries = ARPTableParser.parse(Data(hidden))
        XCTAssertEqual(entries.map(\.macAddress), [nil, nil])
        XCTAssertEqual(ARPLookup.state(forIP: "192.168.1.1", in: entries), .hidden)
        // Only the exact placeholder is hidden, not every locally administered address.
        XCTAssertEqual(ARPTableParser.parse(Data(makeEntry(ip: (192, 168, 1, 3), mac: [2, 0, 0, 0, 0, 1]))).first?.macAddress, "02:00:00:00:00:01")
    }

    func test_parse_incompleteARPEntry_noLinkLayerAddressYet_macAddressIsNil() {
        let buffer = makeEntry(ip: (192, 168, 1, 3), mac: nil)
        let entries = ARPTableParser.parse(Data(buffer))
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries[0].ipAddress, "192.168.1.3")
        XCTAssertNil(entries[0].macAddress)
    }

    func test_parse_multipleEntries_decodesAllIndependently() {
        var buffer = makeEntry(ip: (10, 0, 0, 1), mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
        buffer += makeEntry(ip: (10, 0, 0, 2), mac: [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB])
        let entries = ARPTableParser.parse(Data(buffer))
        XCTAssertEqual(entries.count, 2)
        XCTAssertEqual(entries[0].ipAddress, "10.0.0.1")
        XCTAssertEqual(entries[0].macAddress, "00:11:22:33:44:55")
        XCTAssertEqual(entries[1].ipAddress, "10.0.0.2")
        XCTAssertEqual(entries[1].macAddress, "66:77:88:99:aa:bb")
    }

    func test_parse_entryMissingLLINFOFlag_isFilteredOut() {
        // Defensive filter mirroring arp.c's own re-check of rtm_flags even
        // after requesting an already-filtered dump.
        let buffer = makeEntry(ip: (192, 168, 1, 9), mac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], llinfo: false)
        let entries = ARPTableParser.parse(Data(buffer))
        XCTAssertTrue(entries.isEmpty)
    }

    func test_parse_emptyBuffer_returnsEmpty() {
        XCTAssertTrue(ARPTableParser.parse(Data()).isEmpty)
    }

    func test_parse_truncatedBuffer_shorterThanOneHeader_doesNotCrash() {
        let buffer: [UInt8] = [0x01, 0x02, 0x03]
        XCTAssertTrue(ARPTableParser.parse(Data(buffer)).isEmpty)
    }

    func test_parse_truncatedMessage_msgLenExceedsBufferBounds_stopsWithoutCrashing() {
        var buffer = makeEntry(ip: (192, 168, 1, 5), mac: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
        buffer.removeLast(4) // truncate: rtm_msglen now overstates what's actually present
        XCTAssertTrue(ARPTableParser.parse(Data(buffer)).isEmpty)
    }

    // MARK: - expire

    func test_parseReadsExpire() {
        var buffer = makeEntry(ip: (192, 168, 1, 8), mac: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
        let expires: Int32 = 1_800_000_000
        for i in 0..<4 { buffer[48 + i] = UInt8((expires >> Int32(8 * i)) & 0xFF) }
        XCTAssertEqual(ARPTableParser.parse(Data(buffer))[0].expires, expires)
        XCTAssertEqual(ARPTableParser.parse(Data(makeEntry(ip: (192, 168, 1, 9), mac: nil)))[0].expires, 0)
    }

    func test_isFresh_comparesExpiryMinusMaxAgeToScanStart() {
        let start = Date(timeIntervalSince1970: 1_000_000)
        XCTAssertTrue(ARPTableEntry(ipAddress: "a", macAddress: nil, expires: 1_001_200).isFresh(since: start, maxAge: 1200))
        XCTAssertTrue(ARPTableEntry(ipAddress: "a", macAddress: nil, expires: 1_001_196).isFresh(since: start, maxAge: 1200))
        XCTAssertFalse(ARPTableEntry(ipAddress: "a", macAddress: nil, expires: 1_001_194).isFresh(since: start, maxAge: 1200))
        XCTAssertFalse(ARPTableEntry(ipAddress: "a", macAddress: nil, expires: 0).isFresh(since: start, maxAge: 1200))
    }

    // MARK: - entry state

    /// `makeEntry` with the header fields the kernel sets: interface index, added flags and expiry.
    private func makeState(mac: [UInt8]?, index: UInt16 = 0, flags: Int32 = 0, expires: Int32 = 0) -> ARPTableEntry? {
        var buffer = makeEntry(ip: (192, 0, 2, 7), mac: mac)
        let all = Int32(RTF_LLINFO) | flags
        buffer.replaceSubrange(4..<6, with: withUnsafeBytes(of: index.littleEndian) { Array($0) })
        buffer.replaceSubrange(8..<12, with: withUnsafeBytes(of: all.littleEndian) { Array($0) })
        buffer.replaceSubrange(48..<52, with: withUnsafeBytes(of: expires.littleEndian) { Array($0) })
        return ARPTableParser.parse(Data(buffer)).first
    }

    private let start = Date(timeIntervalSince1970: 1_800_000_000)
    private let realMAC: [UInt8] = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01]

    func test_linkAddressLength_tellsAReplyFromAnUnfinishedEntry() {
        XCTAssertEqual(makeState(mac: realMAC)?.hasLinkAddress, true)
        let hidden = makeState(mac: [2, 0, 0, 0, 0, 0])
        XCTAssertEqual(hidden?.hasLinkAddress, true)
        XCTAssertNil(hidden?.macAddress)
        XCTAssertEqual(makeState(mac: nil)?.hasLinkAddress, false)
    }

    func test_parseReadsInterfaceTypeAndFlags() {
        let entry = makeState(mac: realMAC, index: 300, flags: 0x8)
        XCTAssertEqual(entry?.interfaceIndex, 300)
        XCTAssertEqual(entry?.linkType, 6)
        XCTAssertEqual(entry?.flags, Int32(RTF_LLINFO) | 0x8)
    }

    func test_provesReply_needsALinkAddressAnExpiryAndNoSpecialFlag() {
        let fresh: Int32 = 1_800_001_200
        XCTAssertEqual(makeState(mac: realMAC, expires: fresh)?.provesReply(since: start, maxAge: 1200), true)
        XCTAssertEqual(makeState(mac: [2, 0, 0, 0, 0, 0], expires: fresh)?.provesReply(since: start, maxAge: 1200), true)
        XCTAssertEqual(makeState(mac: nil, expires: fresh)?.provesReply(since: start, maxAge: 1200), false)
        XCTAssertEqual(makeState(mac: realMAC, expires: 0)?.provesReply(since: start, maxAge: 1200), false)
        for flag in [RTF_REJECT, RTF_STATIC, RTF_LOCAL, RTF_BROADCAST, RTF_MULTICAST] {
            XCTAssertEqual(makeState(mac: realMAC, flags: Int32(flag), expires: fresh)?.provesReply(since: start, maxAge: 1200), false, "flag \(flag)")
        }
    }

    func test_provesReply_window() {
        XCTAssertEqual(makeState(mac: realMAC, expires: 1_800_001_200 - 170)?.provesReply(since: start, maxAge: 1200), true)
        XCTAssertEqual(makeState(mac: realMAC, expires: 1_800_001_200 - 190)?.provesReply(since: start, maxAge: 1200), false)
    }

    // MARK: - IPv6

    private func makeIPv6(_ text: String, scope: UInt32 = 0, embedded: UInt8 = 0, index: UInt16 = 0) -> [UInt8] {
        var dst = sockaddr_in6()
        dst.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        dst.sin6_family = sa_family_t(AF_INET6)
        dst.sin6_scope_id = scope
        inet_pton(AF_INET6, text, &dst.sin6_addr)
        var dstBytes = withUnsafeBytes(of: &dst) { Array($0) }
        if embedded > 0 { dstBytes[11] = embedded }
        let gateway: [UInt8] = [14, UInt8(AF_LINK), 0, 0, 6, 0, 6, 0] + realMAC + [0, 0]
        var header = rt_msghdr()
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + dstBytes.count + gateway.count)
        header.rtm_index = index
        header.rtm_flags = Int32(RTF_LLINFO)
        header.rtm_addrs = Int32(RTA_DST) | Int32(RTA_GATEWAY)
        return withUnsafeBytes(of: &header) { Array($0) } + dstBytes + gateway
    }

    func test_parse_IPv6Neighbour() {
        let entry = ARPTableParser.parse(Data(makeIPv6("2001:db8::7"))).first
        XCTAssertEqual(entry?.ipAddress, "2001:db8::7")
        XCTAssertEqual(entry?.macAddress, "00:00:5e:00:53:01")
    }

    func test_parse_linkLocalIPv6_namesItsInterface() {
        // Interface 1 is the loopback on every Apple system. The kernel may also write the index into the address itself.
        XCTAssertEqual(ARPTableParser.parse(Data(makeIPv6("fe80::7", scope: 1))).first?.ipAddress, "fe80::7%lo0")
        XCTAssertEqual(ARPTableParser.parse(Data(makeIPv6("fe80::7", embedded: 1))).first?.ipAddress, "fe80::7%lo0")
        XCTAssertEqual(ARPTableParser.parse(Data(makeIPv6("fe80::7", index: 1))).first?.ipAddress, "fe80::7%lo0")
        XCTAssertEqual(ARPTableParser.parse(Data(makeIPv6("fe80::7", scope: 65_000))).first?.ipAddress, "fe80::7%65000")
    }

    func test_parse_everyCutLength_doesNotCrash() {
        for whole in [makeIPv6("fe80::7", scope: 1), makeEntry(ip: (192, 0, 2, 7), mac: realMAC)] {
            for length in 0..<whole.count {
                XCTAssertTrue(ARPTableParser.parse(Data(whole.prefix(length))).isEmpty)
                // The message length agrees with the cut, so the addresses inside are what ends early.
                guard length >= 2 else { continue }
                var cut = Array(whole.prefix(length))
                (cut[0], cut[1]) = (UInt8(length & 0xFF), UInt8(length >> 8))
                _ = ARPTableParser.parse(Data(cut))
            }
        }
    }

    // MARK: - ARPLookup

    func test_lookup_resolvedMAC_isReturned() {
        let entries = [ARPTableEntry(ipAddress: "10.0.0.7", macAddress: "00:17:6f:01:02:03")]
        XCTAssertEqual(ARPLookup.state(forIP: "10.0.0.7", in: entries), .resolved("00:17:6f:01:02:03"))
    }

    func test_lookup_noEntryWhileOthersShowMACs_isMissing() {
        let entries = [ARPTableEntry(ipAddress: "10.0.0.1", macAddress: "aa:bb:cc:dd:ee:ff"),
                       ARPTableEntry(ipAddress: "10.0.0.7", macAddress: nil)]
        XCTAssertEqual(ARPLookup.state(forIP: "10.0.0.7", in: entries), .missing)
        XCTAssertEqual(ARPLookup.state(forIP: "10.0.0.9", in: entries), .missing)
        XCTAssertEqual(ARPLookup.state(forIP: "10.0.0.9", in: []), .missing)
    }

    func test_lookup_everyMACZeroed_isHidden() {
        let entries = [ARPTableEntry(ipAddress: "10.0.0.1", macAddress: nil), ARPTableEntry(ipAddress: "10.0.0.7", macAddress: nil)]
        XCTAssertEqual(ARPLookup.state(forIP: "10.0.0.7", in: entries), .hidden)
        XCTAssertEqual(ARPLookup.state(forIP: "10.0.0.9", in: entries), .hidden)
    }
}
