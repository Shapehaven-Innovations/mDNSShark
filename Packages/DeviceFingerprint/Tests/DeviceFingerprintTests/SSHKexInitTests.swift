import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("SSH algorithm lists")
struct SSHKexInitTests {
    /// The lists a dropbear router sends.
    private let lists = ["curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256,kex-strict-s-v00@openssh.com", "ssh-ed25519,rsa-sha2-256,ssh-rsa",
                         "chacha20-poly1305@openssh.com,aes128-ctr", "chacha20-poly1305@openssh.com,aes256-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]

    private func message(_ lists: [String], version: String = "SSH-2.0-dropbear\r\n", type: UInt8 = 20, follows: UInt8 = 0) -> Data {
        func number(_ n: Int) -> [UInt8] { [UInt8(n >> 24 & 255), UInt8(n >> 16 & 255), UInt8(n >> 8 & 255), UInt8(n & 255)] }
        let body = [type] + [UInt8](repeating: 7, count: 16) + lists.flatMap { number($0.utf8.count) + Array($0.utf8) } + [follows, 0, 0, 0, 0]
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

    @Test func everyListAndTheTextBeforeTheVersionAreKept() throws {
        let plain = try #require(SSHKexInit.parse(message(lists)))
        #expect(plain.preamble.isEmpty && plain.compression == ["none"] && plain.languages.isEmpty && !plain.firstPacketFollows)
        #expect(plain.ciphersToServer == ["chacha20-poly1305@openssh.com", "aes128-ctr"] && plain.ciphersToClient == ["chacha20-poly1305@openssh.com", "aes256-ctr"])
        let other = Array(lists.prefix(5)) + ["hmac-sha1", "none", "zlib@openssh.com", "en,de", "de,fr"]
        let full = try #require(SSHKexInit.parse(message(other, version: "Welcome\r\n\r\nLine 2\r\nSSH-2.0-dropbear\r\n", follows: 1)))
        #expect(full.preamble == ["Welcome", "Line 2"] && full.macsToServer == ["hmac-sha2-256"] && full.macsToClient == ["hmac-sha1"])
        #expect(full.macs == ["hmac-sha2-256", "hmac-sha1"] && full.compressionToClient == ["zlib@openssh.com"])
        #expect(full.languages == ["en", "de", "fr"] && full.firstPacketFollows)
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

    private func read(_ data: Data, by size: Int) -> SSHReplyReader {
        var reader = SSHReplyReader(), at = 0
        while at < data.count, !reader.add(data[at..<min(at + size, data.count)]) { at += size }
        return reader
    }

    @Test func theReaderKeepsItsPlace() {
        let whole = message(lists, version: "Welcome\r\nSSH-2.0-dropbear\r\n")
        for size in [1, 3, 16, whole.count] {
            let reader = read(whole, by: size)
            #expect(reader.algorithms == SSHKexInit.parse(whole) && reader.algorithms != nil && reader.incomplete(.timedOut) == nil)
        }
        let lines = read(Data(repeating: 0x0A, count: 40_000), by: 16)
        #expect(lines.examinedBytes == SSHKexInit.maxBytes && lines.incomplete(.timedOut) == "Cut at 35,000 bytes")
    }

    @Test func anExchangeThatStopsSaysWhy() {
        let part = read(message(lists).dropLast(30), by: 16), version = read(Data("SSH-2.0-dropbear\r\n".utf8), by: 16)
        for reader in [part, version] { #expect(reader.incomplete(.timedOut) == "Ended at the timeout" && reader.incomplete(.closedEarly) == "Closed early") }
        // A port that says something else and hangs up is done.
        let other = read(Data("Too many users\r\n".utf8), by: 16)
        #expect(other.incomplete(.closedEarly) == nil && other.incomplete(.timedOut) == "Ended at the timeout")
        #expect(SSHReplyReader().incomplete(.timedOut) == nil)
    }
}
