import XCTest
@testable import DeviceFingerprint

final class HTTPBannerParserTests: XCTestCase {
    func test_loginSign_needsAnAnswerAndASign() {
        func sign(_ status: String, _ headers: String = "", _ body: String) -> String? {
            HTTPBannerParser.parse(Data("HTTP/1.1 \(status)\r\n\(headers)\r\n\r\n\(body)".utf8))?.loginSign
        }
        XCTAssertEqual(sign("200 OK", "Server: nginx", "<title>Admin Panel</title>"), "Title: Admin Panel")
        XCTAssertEqual(sign("200 OK", "Server: a", "<title>Please log in</title>"), "Title: Please log in")
        XCTAssertEqual(sign("200 OK", "Server: a", "<input TYPE = 'password'>"), "Password field")
        XCTAssertEqual(sign("401 Unauthorized", "WWW-Authenticate: Basic realm=\"R7000\"", ""), "Login prompt: R7000")
        XCTAssertNil(sign("200 OK", "Server: a", "<title>Weather station</title>"))
        XCTAssertNil(sign("200 OK", "Server: a", "<title>Blog in brief</title>"))
        XCTAssertNil(sign("301 Moved", "Location: https://192.168.1.1/", "<title>Login</title>"))
        XCTAssertNil(sign("404 Not Found", "Server: a", "<title>Router</title>"))
    }

    func test_wellFormedResponse_allThreeFieldsPresent() {
        let raw = """
        HTTP/1.1 401 Unauthorized\r
        Server: lighttpd/1.4.45\r
        WWW-Authenticate: Basic realm="NETGEAR R7000"\r
        Content-Type: text/html\r
        \r
        <html><head><title>401 Authorization Required</title></head><body>nope</body></html>
        """.data(using: .utf8)!

        let info = HTTPBannerParser.parse(raw)
        XCTAssertEqual(info?.server, "lighttpd/1.4.45")
        XCTAssertEqual(info?.title, "401 Authorization Required")
        XCTAssertEqual(info?.authRealm, "NETGEAR R7000")
    }

    func test_responseMissingSomeFields() {
        let raw = """
        HTTP/1.1 200 OK\r
        Server: nginx\r
        Content-Type: text/html\r
        \r
        <html><body>No title here, no auth header</body></html>
        """.data(using: .utf8)!

        let info = HTTPBannerParser.parse(raw)
        XCTAssertEqual(info?.server, "nginx")
        XCTAssertNil(info?.title)
        XCTAssertNil(info?.authRealm)
    }

    func test_noHeadersAtAll_justBody() {
        let raw = """
        \r
        <html><head><title>Just A Body</title></head></html>
        """.data(using: .utf8)!

        let info = HTTPBannerParser.parse(raw)
        XCTAssertNil(info?.server)
        XCTAssertNil(info?.authRealm)
        XCTAssertEqual(info?.title, "Just A Body")
    }

    func test_completelyNonHTTPResponse_garbageBytes() {
        let raw = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x01, 0x02, 0x03])
        // Must never crash; either nil or all-nil fields is acceptable.
        let info = HTTPBannerParser.parse(raw)
        if let info = info {
            XCTAssertNil(info.server)
            XCTAssertNil(info.title)
            XCTAssertNil(info.authRealm)
        }
    }

    func test_emptyResponse() {
        let info = HTTPBannerParser.parse(Data())
        XCTAssertNil(info?.server)
        XCTAssertNil(info?.title)
        XCTAssertNil(info?.authRealm)
    }

    func test_lowercaseHeaders_caseInsensitiveMatch() {
        let raw = """
        HTTP/1.1 401 Unauthorized\r
        server: Boa/0.94.14rc21\r
        www-authenticate: Basic realm="TP-LINK Wireless N Router WR841N"\r
        \r
        <html><head><title>lowercase test</title></head></html>
        """.data(using: .utf8)!

        let info = HTTPBannerParser.parse(raw)
        XCTAssertEqual(info?.server, "Boa/0.94.14rc21")
        XCTAssertEqual(info?.authRealm, "TP-LINK Wireless N Router WR841N")
        XCTAssertEqual(info?.title, "lowercase test")
    }

    // MARK: everything else the reply holds

    private func parse(_ headers: String, _ body: String = "") -> HTTPBannerInfo? { HTTPBannerParser.parse(Data("HTTP/1.1 200 OK\r\n\(headers)\r\n\r\n\(body)".utf8)) }
    private func page(_ body: String, _ headers: String = "Content-Type: text/html") -> [String] { parse(headers, body)?.page.map { "\($0.label): \($0.value)" } ?? [] }

    func test_everyHeaderIsKept_repeatsIncluded() {
        let info = parse("Set-Cookie: SESSID_NAS=abc; Path=/\r\nSet-Cookie: SESSID_NAS=abc; Path=/\r\nETag: \"1\"\r\nX-Long: a\r\n b")
        XCTAssertEqual(info?.headers.map(\.name), ["Set-Cookie", "Set-Cookie", "ETag", "X-Long"])
        XCTAssertEqual(info?.headers.last?.value, "a b")
        XCTAssertEqual(info?.cookieNames, ["SESSID_NAS"])
    }

    func test_everyRealmIsKept() {
        let info = parse("WWW-Authenticate: Basic realm=\"A\"\r\nWWW-Authenticate: Digest realm=\"B\", nonce=\"x\"")
        XCTAssertEqual(info?.realms, ["A", "B"])
        XCTAssertEqual(info?.authRealm, "A")
        XCTAssertEqual(parse("WWW-Authenticate: Basic realm=\"A\", Digest realm=B")?.realms, ["A", "B"])
    }

    func test_pageParts() {
        XCTAssertTrue(page("<h1>Model <b>X200</b></h1>").contains("Heading: Model X200"))
        XCTAssertEqual(page("<p>Port <b>4</b> down</p><script>var fw='2.1'</script><style>.fw { color: red }</style>"), ["Page text: Port 4 down", "Script: var fw='2.1'", "Style: .fw { color: red }"])
        XCTAssertEqual(page("<title>T</title><meta content='Acme 3' name=generator><meta property=og:site content=\"a>b\"><style>p{}</style><!-- build 7 --><SCRIPT SRC=/a.js></SCRIPT><link href='/b.css'><img src=c.png>"),
                       ["Generator: Acme 3", "Meta og:site: a>b", "Style: p{}", "Path: /a.js", "Path: /b.css", "Path: c.png", "Comment: build 7"])
        XCTAssertEqual(parse("Content-Type: text/html", "<meta name=generator content=Acme>")?.generator, "Acme")
        XCTAssertEqual(page("one<br>two<td>three"), ["Page text: one two three"])
    }

    func test_otherBodies() {
        XCTAssertEqual(page("{\"fw\":\"2.1\"}", "Content-Type: application/json"), ["Body: {\"fw\":\"2.1\"}"])
        XCTAssertEqual(page("{\"fw\":\"2.1\"}", "Server: a"), ["Body: {\"fw\":\"2.1\"}"])
        let binary = HTTPBannerParser.parse(Data("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n".utf8) + Data([0x89, 0xFF, 0x00]))
        XCTAssertEqual(binary?.page.map(\.value), ["89 ff 00"])
    }

    func test_chunksAreJoinedFirst() {
        let info = parse("Content-Type: text/html\r\nTransfer-Encoding: chunked", "8\r\n<title>A\r\nd\r\ncme</title>ok\r\n0\r\n\r\n")
        XCTAssertEqual(info?.title, "Acme")
        XCTAssertEqual(info?.page.map(\.value), ["ok"])
    }

    func test_aCutCharacterDoesNotSpoilTheText() {
        let info = HTTPBannerParser.parse(Data("HTTP/1.1 200 OK\r\n\r\n<title>B\u{FC}ro</title>".utf8) + Data([0xC3]))
        XCTAssertEqual(info?.title, "B\u{FC}ro")
    }

    func test_factsOfAPort() {
        let info = parse("Server: nginx\r\nLogin page: x\r\nName: y\r\nX-Powered-By: PHP/7.4\r\nContent-Type: text/html", "<title>T</title><p>" + String(repeating: "a", count: 5_000))
        let facts = info?.facts(port: 80) ?? []
        func fact(_ label: String) -> DeviceFact? { facts.first { $0.label == label } }
        XCTAssertEqual(facts.filter { $0.label == "Server" }.count, 1)
        XCTAssertTrue(fact("Login page")?.isDeviceLabel == true && fact("Name")?.isDeviceLabel == true && fact("Name")?.part == .header)
        XCTAssertEqual(fact("X-Powered-By")?.appLabel, "X-Powered-By")
        XCTAssertTrue(fact("Page text")?.isCut == true && fact("Page text")?.part == .page)
        XCTAssertEqual(facts.prefix(3).map(\.label), ["Status", "Server", "Title"])
        XCTAssertNil(parse("X: y", "<meta name='Server' content=z><h1></h1>")?.facts(port: 80).first { $0.appLabel == "Meta Server" })
    }

    func test_hostilePagesEndQuickly() {
        for body in [String(repeating: "<", count: 65_000), String(repeating: "<a '", count: 16_000) + ">", String(repeating: "<!--", count: 16_000), String(repeating: "<script>", count: 8_000),
                     String(repeating: "<h1>a", count: 13_000), String(repeating: "<a \" '>", count: 9_000), "<h1", "<", "</", "<meta name=", "<script src='"] {
            let start = Date()
            _ = parse("Content-Type: text/html", body)?.facts(port: 80)
            XCTAssertLessThan(Date().timeIntervalSince(start), 2)
        }
    }

    func test_differentHeadersMakeDifferentReplies() {
        XCTAssertNotEqual(parse("A: 1"), parse("A: 2"))
        XCTAssertEqual(parse("A: 1"), parse("A: 1"))
    }

    func test_theStatusKeepsItsReason() {
        func status(_ line: String) -> String? { HTTPBannerParser.parse(Data((line + "\r\nServer: a\r\n\r\n").utf8))?.facts(port: 80).first { $0.appLabel == "Status" }?.value }
        XCTAssertEqual(status("HTTP/1.1 401 Unauthorized"), "HTTP/1.1 401 Unauthorized")
        XCTAssertEqual(status("HTTP/1.1 500 Acme NVR v2  busy"), "HTTP/1.1 500 Acme NVR v2  busy")
        XCTAssertEqual(status("HTTP/1.1 200"), "HTTP/1.1 200")
        // A code no standard knows is shown and never read as a login or a redirect.
        XCTAssertEqual(status("HTTP/1.1 999 Odd"), "HTTP/1.1 999 Odd")
        XCTAssertNil(HTTPBannerParser.parse(Data("HTTP/1.1 999 Odd\r\n\r\n".utf8))?.statusCode)
        XCTAssertNil(status("hello"))
    }

    func test_anSSDPReplyIsAHead() {
        let long = "http://192.0.2.40/" + String(repeating: "a", count: 1_500)
        let head = HTTPBannerParser.Head(Data("NOTIFY * HTTP/1.1\r\nLOCATION: \(long)\r\nEXT:\r\nUSN: uuid:1\r\nX-Name: Caf".utf8) + Data([0xE9]) + Data("\r\n\r\n".utf8))
        XCTAssertEqual(head.statusLine, "NOTIFY * HTTP/1.1")
        XCTAssertNil(head.statusCode)
        XCTAssertEqual(head.lines.map(\.name), ["LOCATION", "EXT", "USN", "X-Name"])
        XCTAssertTrue(head.first("location") == long && head.lines[1].value.isEmpty && head.first("usn") == "uuid:1" && head.first("x-name") == "Café")
        XCTAssertNil(HTTPBannerParser.Head(Data([1, 2])).statusLine)
    }

    func test_aRepeatedReplyAddsWhatIsNew() {
        var head = HTTPBannerParser.Head(Data("HTTP/1.1 200 OK\r\nST: a\r\nDATE: 1\r\n\r\n".utf8))
        head.add(HTTPBannerParser.Head(Data("HTTP/1.1 200 OK\r\nst: a\r\nST: b\r\nDate: 2\r\nX: y\r\n\r\n".utf8)))
        XCTAssertEqual(head.lines.map { "\($0.name)=\($0.value)" }, ["ST=a", "DATE=2", "ST=b", "X=y"])
    }
}
