import Testing
import Foundation
@testable import mDNSShark

@Suite("Waiting for a socket holds no thread")
struct SocketWaitTests {
    private func boundSocket() throws -> (fd: Int32, address: sockaddr_in) {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        try #require(fd >= 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0 }
        }
        try #require(bound)
        return (fd, address)
    }

    @Test("a datagram makes the socket readable before the timeout")
    func readable() async throws {
        let (fd, address) = try boundSocket()
        defer { close(fd) }
        var target = address
        let sent = withUnsafePointer(to: &target) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, "hi", 2, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        try #require(sent == 2)
        #expect(await SocketWait.readable(fd, timeout: 5))
        var buffer = [UInt8](repeating: 0, count: 8)
        #expect(recv(fd, &buffer, buffer.count, 0) == 2)
    }

    @Test("many silent sockets time out together instead of in turns")
    func manyAtOnce() async throws {
        let sockets = try (0..<100).map { _ in try boundSocket().fd }
        defer { sockets.forEach { close($0) } }
        let start = ContinuousClock.now
        let answers = await withTaskGroup(of: Bool.self) { group in
            for fd in sockets { group.addTask { await SocketWait.readable(fd, timeout: 0.5) } }
            return await group.reduce(into: [Bool]()) { $0.append($1) }
        }
        #expect(answers.count == 100 && !answers.contains(true))
        // One blocked thread per core would need at least 6 s for these.
        #expect(ContinuousClock.now - start < .seconds(3))
    }
}
