import Foundation
import Testing
@testable import HTTPExchange

@Suite struct CurlFormatterTests {
    @Test func dropsHopByHopHeadersKeepsAuthorization() {
        let record = exchange(request: requestMessage("GET", "/v1?a=1&b=2", headers: [
            ("Host", "api.example.com"), ("content-length", "0"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked"),
            ("Authorization", "Bearer s3cret"), ("Cookie", "a=b"), ("Accept-Encoding", "gzip")
        ]))
        #expect(CurlFormatter.command(for: record) == "curl -X GET 'https://api.example.com/v1?a=1&b=2'"
            + " -H 'Authorization: Bearer s3cret' -H 'Cookie: a=b' -H 'Accept-Encoding: gzip' --compressed")
    }

    @Test func escapesSingleQuotes() {
        let record = exchange(request: requestMessage("POST", "/it's", headers: [("X", "a'b; rm -rf $(x)")], body: bytes("it's")))
        #expect(CurlFormatter.command(for: record) == #"curl -X POST 'https://api.example.com/it'\''s' -H 'X: a'\''b; rm -rf $(x)' --data-raw 'it'\''s'"#)
    }

    @Test func quoteWithACombiningMarkIsStillEscaped() {
        let command = CurlFormatter.command(for: exchange(request: requestMessage("POST", body: bytes("a'\u{301};id;'\u{301}"))))
        let expected = bytes("--data-raw 'a'\\''\u{301};id;'\\''\u{301}'")
        #expect(command.map { Data($0.utf8).range(of: expected) != nil } == true)
    }

    @Test func bodyStartingWithAtSignUsesDataRaw() {
        let command = CurlFormatter.command(for: exchange(request: requestMessage("POST", body: bytes("@handle"))))
        #expect(command?.contains("--data-raw '@handle'") == true)
    }

    @Test func binaryBodyBecomesFileReference() {
        let expected = " --data-binary @body.bin\n# body.bin: 3 bytes, not included; export the exchange for the bytes"
        #expect(CurlFormatter.command(for: exchange(request: requestMessage("POST", body: Data([0xFF, 0, 1]))))?.hasSuffix(expected) == true)
        #expect(CurlFormatter.command(for: exchange(request: requestMessage("POST", body: nil, bodyLength: 3)))?.hasSuffix(expected) == true)
    }

    /// A pasted control character such as ETX can end the quoted line in a terminal and run what follows.
    @Test func controlCharactersNeverReachTheCommand() throws {
        let record = exchange(request: requestMessage("POST", headers: [("A", "x\u{3}y"), ("@/etc/passwd", "z"), ("B", "ok")], body: bytes("a\u{3}b")))
        let command = try #require(CurlFormatter.command(for: record))
        #expect(command.contains("\u{3}") == false)
        #expect(command.contains("passwd") == false)
        #expect(command.contains("-H 'B: ok'"))
        #expect(command.contains("--data-binary @body.bin"))
        #expect(command.hasSuffix("# 2 headers left out: not valid in a command"))
    }

    @Test func cutBodySaysSo() {
        let record = exchange(request: requestMessage("POST", body: bytes("abc"), bodyLength: 10, truncated: true))
        #expect(CurlFormatter.command(for: record)?.hasSuffix("--data-raw 'abc'\n# body cut: first 3 of 10 bytes") == true)
    }

    @Test func curlSpecialCases() {
        #expect(CurlFormatter.command(for: exchange(request: requestMessage("GET", "/?id[]=1"))) == "curl -X GET 'https://api.example.com/?id[]=1' --globoff")
        #expect(CurlFormatter.command(for: exchange(request: requestMessage("HEAD"))) == "curl -X HEAD 'https://api.example.com/' --head")
        #expect(CurlFormatter.command(for: exchange(request: requestMessage(headers: [("X", "")])))?.hasSuffix("-H 'X;'") == true)
    }

    /// These are legal method characters, so a hostile app can send them.
    @Test(arguments: ["GET|id", "`id`", "$HOME", "GET&id", "a'b"])
    func methodNeverRunsInAShell(method: String) {
        let quoted = "'" + method.replacingOccurrences(of: "'", with: #"'\''"#) + "'"
        #expect(CurlFormatter.command(for: exchange(request: requestMessage(method))) == "curl -X \(quoted) 'https://api.example.com/'")
    }

    @Test func hostIsKeptOnlyWhenTheURLWouldSendAnother() {
        func command(_ host: String, port: UInt16 = 443) -> String? {
            CurlFormatter.command(for: exchange(port: port, request: requestMessage(headers: [("Host", host)])))
        }
        #expect(command("API.example.com") == "curl -X GET 'https://api.example.com/'")
        #expect(command("api.example.com:443") == "curl -X GET 'https://api.example.com/'")
        #expect(command("api.example.com:8443", port: 8443) == "curl -X GET 'https://api.example.com:8443/'")
        #expect(command("other.example.net") == "curl -X GET 'https://api.example.com/' -H 'Host: other.example.net'")
    }

    @Test func nilWithoutRequest() {
        #expect(CurlFormatter.command(for: exchange(request: nil)) == nil)
    }

    @Test func urlComposition() {
        #expect(exchange(port: 8443).url == "https://api.example.com:8443/")
        #expect(exchange(host: "2001:db8::1").url == "https://[2001:db8::1]/")
        #expect(exchange(request: requestMessage("GET", "http://other/x")).url == "http://other/x")
        #expect(exchange(request: requestMessage("GET", "/r?u=http://x")).url == "https://api.example.com/r?u=http://x")
        #expect(exchange(request: requestMessage("OPTIONS", "*")).url == "https://api.example.com")
        #expect(exchange(request: nil).url == nil)
    }
}
