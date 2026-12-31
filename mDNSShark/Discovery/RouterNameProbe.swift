import Foundation
import DeviceFingerprint

/// Asks the router, by plain DNS, which name it has for an address on this network. Many routers know the name a phone gave when it joined.
enum RouterNameProbe {
    /// `unread` gets each reply that is no answer to the question.
    static func lookup(ip: String, router: String, port: UInt16 = 53, pacer: UDPSendPacer, timeout: TimeInterval = 1.5, unread: (UDPReplies.Reply) async -> Void) async -> ReverseDNSPacket.Answer? {
        let id = UInt16.random(in: 1...UInt16.max)
        guard let payload = ReverseDNSPacket.query(ipv4: ip, id: id) else { return nil }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard inet_pton(AF_INET, router, &address.sin_addr) == 1 else { return nil }
        await pacer.waitTurn()
        guard !Task.isCancelled else { return nil }

        let sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else { return nil }
        defer { close(sock) }
        let isDirect = ScanRoute.shared.bind(sock)
        // Connected, so the system drops replies from any other address.
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard connected == 0 else { return nil }
        // With the local port, so "hide own scan" never hides the user's own lookups at this router.
        let probe = ScanTrafficLedger.shared.record(ip: router, port: Int(port), isDirect: isDirect)
        var local = sockaddr_in(), length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &local) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(sock, $0, &length) }
        }
        if named == 0 { ScanTrafficLedger.shared.setLocalPort(Int(UInt16(bigEndian: local.sin_port)), of: probe) }
        guard payload.withUnsafeBytes({ send(sock, $0.baseAddress, $0.count, 0) }) == payload.count else { return nil }
        // The first valid answer ends the wait; anything else, such as a late reply to an earlier question, does not.
        let end = Date(timeIntervalSinceNow: timeout)
        while case let left = end.timeIntervalSinceNow, left > 0, await SocketWait.readable(sock, timeout: left) {
            guard let reply = UDPReplies.receive(sock) else { return nil }
            if let answer = ReverseDNSPacket.answer(from: reply.data, id: id) { return answer }
            await unread(reply)
        }
        return nil
    }
}
