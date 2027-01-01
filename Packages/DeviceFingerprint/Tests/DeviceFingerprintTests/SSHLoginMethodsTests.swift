import CommonCrypto
import CryptoKit
import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("SSH login methods")
struct SSHLoginMethodsTests {
    @Test func mpintFollowsTheRFC() {
        #expect(SSHLoginMethods.mpint([0, 0, 0x7F]) == [0, 0, 0, 1, 0x7F])
        #expect(SSHLoginMethods.mpint([0x80, 1]) == [0, 0, 0, 3, 0, 0x80, 1])
        #expect(SSHLoginMethods.mpint([0, 0]) == [0, 0, 0, 0])
    }

    @Test func nothingIsSentBeforeTheServerNamesItself() {
        var session = SSHLoginMethods()
        #expect(session.receive(Data("Welcome\r\nSSH-2.0-Open".utf8)).send.isEmpty)
        let reply = session.receive(Data("SSH_9.6\r\n".utf8))
        #expect(reply.send.starts(with: Data("SSH-2.0-mDNSShark\r\n".utf8)) && reply.outcome == nil)
        // Our own algorithm lists read back with the scanner's parser.
        #expect(SSHKexInit.parse(reply.send)?.ciphers == ["aes128-ctr", "aes256-ctr"])
        #expect(SSHKexInit.parse(reply.send).map { SSHKexInit.legacy(in: $0.macs) } == [])
    }

    @Test func oldOrHostileServersEndTheCheck() {
        var old = SSHLoginMethods()
        #expect(old.receive(Data("SSH-1.5-x\r\n".utf8)).outcome == .unsupported)
        var long = SSHLoginMethods()
        #expect(long.receive(Data(repeating: 0x41, count: 9_000)).outcome == .failed("No SSH version line"))
        var flood = SSHLoginMethods()
        #expect(flood.receive(Data(repeating: 0x0A, count: 500_000)).outcome == .failed("No SSH version line"))
        var broken = SSHLoginMethods()
        #expect(broken.receive(Data("SSH-2.0-x\r\n".utf8) + Data(repeating: 0xFF, count: 64)).outcome == .failed("Unreadable SSH packet"))
        #expect(broken.receive(Data([1, 2, 3])).outcome == nil && broken.receive(Data([1])).send.isEmpty)
    }

    @Test func noCommonAlgorithmIsUnsupported() {
        func number(_ n: Int) -> [UInt8] { [0, 0, UInt8(n >> 8), UInt8(n & 255)] }
        let lists = ["diffie-hellman-group1-sha1", "ssh-dss", "3des-cbc", "3des-cbc", "hmac-md5", "hmac-md5", "none", "none", "", ""]
        let body: [UInt8] = [20] + [UInt8](repeating: 1, count: 16) + lists.flatMap { number($0.utf8.count) + Array($0.utf8) } + [0, 0, 0, 0, 0]
        var padding = 8 - (body.count + 5) % 8
        if padding < 4 { padding += 8 }
        let packet = number(body.count + padding + 1) + [UInt8(padding)] + body + [UInt8](repeating: 0, count: padding)
        var session = SSHLoginMethods()
        #expect(session.receive(Data("SSH-2.0-old\r\n".utf8) + Data(packet)).outcome == .unsupported)
    }

    private func string(_ bytes: [UInt8]) -> [UInt8] { [0, 0, UInt8(bytes.count >> 8), UInt8(bytes.count & 255)] + bytes }
    private func string(_ text: String) -> [UInt8] { string(Array(text.utf8)) }

    /// The blob of a made-up key; `ssh-keygen -lf` prints this fingerprint for it.
    @Test func theHostKeyHasTheFingerprintOpenSSHPrints() throws {
        let blob = try #require(Data(base64Encoded: "AAAAC3NzaC1lZDI1NTE5AAAAIPq7E7ETNxPlLoqSFoAvAcaGy+MmIiVvYKykV2IQ+KIK"))
        var received = SSHLoginMethods.Received()
        received.read([31] + string(Array(blob)) + string("point"))
        #expect(received.hostKeyType == "ssh-ed25519" && received.hostKeySHA256 == "Wmw5SAAgyZqxpxXkWdfYbmOmNtrn1prkJn70LRuRcH8")
    }

    @Test func whatTheServerSaysOnTheWayIsKept() {
        var received = SSHLoginMethods.Received()
        received.read([7, 0, 0, 0, 2] + string("server-sig-algs") + string("ssh-ed25519") + string("raw") + string([0xFF, 1]))
        received.read([53] + string("Staff only\n") + string(""))
        received.read([53] + string("Logged") + string(""))
        #expect(received.banner == "Staff only\nLogged" && received.extensions == ["server-sig-algs": "ssh-ed25519", "raw": "ff 01"])
        received.read([51] + string("publickey") + [0])
        #expect(!received.partialSuccess)
        received.read([51] + string("publickey") + [1])
        #expect(received.partialSuccess && received.disconnect == nil)
        for cut in [[7, 0, 0, 0, 9], [53, 0, 0], [1, 0], [31], [51], []] as [[UInt8]] { received.read(cut) }
        #expect(received.banner == "Staff only\nLogged")
    }

    @Test func aServerThatHangsUpSaysWhy() {
        let body: [UInt8] = [1, 0, 0, 0, 12] + string("Too many connections") + string("")
        let padding = 16 - (body.count + 5) % 8
        let packet = [0, 0, 0, UInt8(body.count + padding + 1), UInt8(padding)] + body + [UInt8](repeating: 0, count: padding)
        var session = SSHLoginMethods()
        #expect(session.receive(Data("SSH-2.0-x\r\n".utf8) + Data(packet)).outcome == .failed("The server ended the connection"))
        #expect(session.received.disconnect == "12: Too many connections")
    }

    @Test("random bytes at any step never crash")
    func randomBytes() {
        for length in [1, 7, 8, 15, 16, 17, 100, 2_000] {
            for _ in 0..<50 {
                var session = SSHLoginMethods()
                _ = session.receive(Data("SSH-2.0-x\r\n".utf8))
                _ = session.receive(Data([0, 0, 0, 12, 4]) + Data((0..<length).map { _ in UInt8.random(in: 0...255) }))
            }
        }
    }
}
