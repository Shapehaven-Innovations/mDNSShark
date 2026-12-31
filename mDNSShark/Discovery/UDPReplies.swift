// mDNSShark/Discovery/UDPReplies.swift
import Foundation
import DeviceFingerprint

/// Asks one host a UDP question and keeps every reply, since a second one can carry more or come from another device.
enum UDPReplies {
    struct Reply: Equatable, Sendable {
        let data: Data
        let sender: String
        let ttl: UInt8?
    }

    /// A reply as received, for one the app cannot read: "UDP 137 from 192.168.1.5: 82 28".
    static func text(_ reply: Reply, port: UInt16) -> String {
        "UDP \(port) from \(reply.sender): " + (reply.data.isEmpty ? "(empty)" : HTTPBannerParser.hex(reply.data))
    }

    /// The largest payload a UDP datagram can carry fits, so no reply is cut.
    private static let bufferSize = 65_535

    /// Sends `payload` once and collects the answers.
    static func ask(ip: String, port: UInt16, payload: Data, pacer: UDPSendPacer, timeout: TimeInterval) async -> (kept: [Reply], more: Int) {
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard inet_pton(AF_INET, ip, &address.sin_addr) == 1 else { return ([], 0) }
        let sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else { return ([], 0) }
        defer { close(sock) }

        await pacer.waitTurn()
        guard !Task.isCancelled else { return ([], 0) }
        ScanTrafficLedger.shared.record(ip: ip, port: Int(port), isDirect: ScanRoute.shared.bind(sock))
        let sent = payload.withUnsafeBytes { bytes in
            withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(sock, bytes.baseAddress, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
        }
        guard sent == payload.count else { return ([], 0) }
        return await collect(sock, timeout: timeout)
    }

    /// Reads until `more` seconds of silence after the last reply, or the timeout. Replies past `limit` are only counted.
    static func collect(_ socket: Int32, timeout: TimeInterval, more: TimeInterval = 0.3, limit: Int = 8) async -> (kept: [Reply], more: Int) {
        var on: Int32 = 1
        setsockopt(socket, IPPROTO_IP, IP_RECVTTL, &on, socklen_t(MemoryLayout<Int32>.size))
        let end = Date(timeIntervalSinceNow: timeout)
        var kept: [Reply] = [], extra = 0, wait = timeout
        while wait > 0, !Task.isCancelled, await SocketWait.readable(socket, timeout: wait) {
            while end.timeIntervalSinceNow > 0, let reply = receive(socket) {
                if kept.count < limit { kept.append(reply) } else { extra += 1 }
            }
            wait = min(more, end.timeIntervalSinceNow)
        }
        return (kept, extra)
    }

    /// The next waiting datagram, nil when there is none.
    static func receive(_ socket: Int32) -> Reply? {
        var buffer = [UInt8](repeating: 0, count: bufferSize), control = [UInt8](repeating: 0, count: 64)
        var sender = sockaddr_in(), ttl: UInt8?
        let count = buffer.withUnsafeMutableBytes { bytes in
            control.withUnsafeMutableBytes { control in
                withUnsafeMutablePointer(to: &sender) { sender in
                    var part = iovec(iov_base: bytes.baseAddress, iov_len: bytes.count)
                    return withUnsafeMutablePointer(to: &part) { part in
                        var message = msghdr(msg_name: sender, msg_namelen: socklen_t(MemoryLayout<sockaddr_in>.size), msg_iov: part, msg_iovlen: 1,
                                             msg_control: control.baseAddress, msg_controllen: socklen_t(control.count), msg_flags: 0)
                        let count = recvmsg(socket, &message, MSG_DONTWAIT)
                        if count >= 0 { ttl = receivedTTL(control, length: Int(message.msg_controllen)) }
                        return count
                    }
                }
            }
        }
        guard count >= 0 else { return nil }
        var name = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &sender.sin_addr, &name, socklen_t(name.count))
        return Reply(data: Data(buffer[0..<count]), sender: String(cString: name), ttl: ttl)
    }

    /// Darwin tags the received TTL as `IP_RECVTTL`, not `IP_TTL`: one byte right after the header, in records padded to four bytes.
    private static func receivedTTL(_ control: UnsafeMutableRawBufferPointer, length: Int) -> UInt8? {
        let headerSize = MemoryLayout<cmsghdr>.size
        var offset = 0
        while offset + headerSize <= length {
            let header = control.loadUnaligned(fromByteOffset: offset, as: cmsghdr.self)
            guard header.cmsg_len > 0, offset + Int(header.cmsg_len) <= length else { return nil }
            if header.cmsg_level == IPPROTO_IP, header.cmsg_type == IP_RECVTTL, Int(header.cmsg_len) > headerSize {
                return control.load(fromByteOffset: offset + headerSize, as: UInt8.self)
            }
            offset += (Int(header.cmsg_len) + 3) & ~3
        }
        return nil
    }
}

/// The decoded replies to one question, by who sent them.
struct UDPAnswers<Answer: Sendable>: Sendable {
    /// From the address that was asked.
    var own: [Answer] = []
    /// From other private addresses, which each answer for themselves.
    var others: [(ip: String, answer: Answer)] = []
    /// Replies that could not be decoded, or that came from an address no device here can have, as text.
    var unread: [(ip: String, text: String)] = []
    /// Replies that were read, and those past the limit.
    var kept = 0, more = 0

    init() {}

    init(_ replies: (kept: [UDPReplies.Reply], more: Int), asked ip: String, port: UInt16, decode: (Data) -> Answer?) {
        for reply in replies.kept {
            let isLocal = reply.sender == ip || SSDPDescriptionFetcher.isLANLocalAddress(reply.sender)
            guard isLocal, let answer = decode(reply.data) else {
                unread.append((isLocal ? reply.sender : ip, UDPReplies.text(reply, port: port)))
                continue
            }
            if reply.sender == ip { own.append(answer) } else { others.append((reply.sender, answer)) }
        }
        kept = replies.kept.count
        more = replies.more
    }

    mutating func add(_ other: UDPAnswers) {
        own += other.own
        others += other.others
        unread += other.unread
        kept += other.kept
        more += other.more
    }

    /// The text of the "Incomplete" fact.
    var incomplete: String? { more > 0 ? "\(kept) replies kept, \(more) more" : nil }
}
