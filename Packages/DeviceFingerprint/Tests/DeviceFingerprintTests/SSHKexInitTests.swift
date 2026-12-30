import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("SSH algorithm lists")
struct SSHKexInitTests {
    /// The lists a dropbear router sends.
    private let lists = ["curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256,kex-strict-s-v00@openssh.com", "ssh-ed25519,rsa-sha2-256,ssh-rsa",
                         "chacha20-poly1305@openssh.com,aes128-ctr", "chacha20-poly1305@openssh.com,aes256-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]

    private func message(_ lists: [String], version: String = "SSH-2.0-dropbear\r\n", type: UInt8 = 20) -> Data {
        func number(_ n: Int) -> [UInt8] { [UInt8(n >> 24 & 255), UInt8(n >> 16 & 255), UInt8(n >> 8 & 255), UInt8(n & 255)] }
        let body = [type] + [UInt8](repeating: 7, count: 16) + lists.flatMap { number($0.utf8.count) + Array($0.utf8) } + [0, 0, 0, 0, 0]
        return Data(Array(version.utf8) + number(body.count + 1 + 6) + [6] + body + [UInt8](repeating: 0, count: 6))
    }

    @Test func readsTheListsInOrder() throws {
        let kex = try #require(SSHKexInit.parse(message(lists)))
        #expect(kex.versionLine == "SSH-2.0-dropbear")
        #expect(kex.keyExchange.first == "curve25519-sha256" && kex.keyExchange.count == 4)
        #expect(kex.hostKeys == ["ssh-ed25519", "rsa-sha2-256", "ssh-rsa"])
        #expect(kex.ciphers == ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-ctr"] && kex.macs == ["hmac-sha2-256"])
    }

    @Test func textBeforeTheVersionLineIsSkipped() {
        #expect(SSHKexInit.parse(message(lists, version: "Welcome\r\nSSH-2.0-OpenSSH_9.6\r\n"))?.versionLine == "SSH-2.0-OpenSSH_9.6")
        #expect(SSHKexInit.versionLine(in: Data("SSH-2.0-x\r\n".utf8)) == "SSH-2.0-x")
        #expect(SSHKexInit.versionLine(in: Data("SSH-2.0-x".utf8)) == nil && SSHKexInit.versionLine(in: Data()) == nil)
    }

    @Test("no cut or changed message crashes or gives lists")
    func brokenMessages() {
        let whole = message(lists)
        for count in 0..<whole.count { #expect(SSHKexInit.parse(whole.prefix(count)) == nil) }
        #expect(SSHKexInit.parse(message(lists, type: 21)) == nil)
        for index in 18..<whole.count {
            var bytes = whole; bytes[index] = 255
            _ = SSHKexInit.parse(bytes)
        }
        #expect(SSHKexInit.parse(message(Array(lists.prefix(3)))) == nil)
    }

    @Test func legacyNamesOnly() {
        let names = ["curve25519-sha256", "diffie-hellman-group14-sha1", "ssh-rsa", "rsa-sha2-256", "ssh-dss", "aes128-cbc", "aes128-ctr", "3des-cbc",
                     "arcfour256", "hmac-sha1", "hmac-md5-96", "hmac-sha2-512", "none"]
        #expect(SSHKexInit.legacy(in: names) == ["diffie-hellman-group14-sha1", "ssh-rsa", "ssh-dss", "aes128-cbc", "3des-cbc", "arcfour256", "hmac-sha1", "hmac-md5-96", "none"])
    }
}
