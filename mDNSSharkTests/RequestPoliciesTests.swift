import Foundation
import HTTPExchange
import Testing
@testable import mDNSShark

@Suite("Header, redirect and confirmation rules of the request tester")
struct RequestPoliciesTests {
    private func header(_ name: String, _ value: String = "v", enabled: Bool = true) -> HeaderField {
        HeaderField(name: name, value: value, enabled: enabled)
    }

    private func draft(_ method: String = "GET", _ url: String = "https://api.example.com/v1/a?x=1", headers: [HeaderField] = [], body: String? = nil) -> RequestDraft {
        RequestDraft(method: method, url: url, headers: headers, body: body)
    }

    // MARK: headers

    @Test func hostAndContentLengthAreTaggedSetByIOSAndNotSent() {
        let rows = [header("HOST"), header("Content-length"), header("X-A")]
        let tags = HeaderPolicy.tags(for: rows)
        #expect(tags == [rows[0].id: .setByIOS, rows[1].id: .setByIOS])
        #expect(HeaderPolicy.outgoing(rows).map(\.0) == ["X-A"])
    }

    @Test func authorizationIsSentWithMayBeReplacedTag() {
        let row = header("authorization", "Bearer x")
        #expect(HeaderPolicy.tags(for: [row]) == [row.id: .mayBeReplaced])
        #expect(HeaderPolicy.outgoing([row]).map(\.1) == ["Bearer x"])
    }

    @Test func duplicateEnabledNamesAreTagged() {
        let rows = [header("X-A"), header("x-a"), header("X-A", enabled: false), header("X-B"), header(""), header("")]
        #expect(HeaderPolicy.tags(for: rows) == [rows[0].id: .duplicate, rows[1].id: .duplicate])
    }

    @Test func disabledRowsAreNotSent() {
        #expect(HeaderPolicy.outgoing([header("X-A", enabled: false), header("X-B")]).map(\.0) == ["X-B"])
    }

    @Test func secretNamesAreFoundInAnyCase() {
        for name in ["AUTHORIZATION", "Cookie", "proxy-authorization", "X-Api-Key", "x-amz-security-TOKEN", "Client-Secret", "Password", "X-Auth", "X-Session-Id"] {
            #expect(HeaderPolicy.isSecretName(name))
        }
        for name in ["Accept", "Content-Type", "X-Trace"] { #expect(!HeaderPolicy.isSecretName(name)) }
    }

    @Test func nameWithSpaceOrColonIsNotToken() {
        #expect(HeaderPolicy.validate(header("X Y")) == .nameNotToken)
        #expect(HeaderPolicy.validate(header("X:Y")) == .nameNotToken)
        #expect(HeaderPolicy.validate(header("")) == .emptyName)
    }

    @Test func valueWithCRLFIsRejected() { #expect(HeaderPolicy.validate(header("A", "a\r\nX-Injected: 1")) == .valueHasLineBreak) }

    @Test func valueWithTabAndSpaceIsAccepted() { #expect(HeaderPolicy.validate(header("A", "a\tb c")) == nil) }

    @Test func valueWithOuterWhitespaceIsRejected() { #expect(HeaderPolicy.validate(header("A", " a")) == .valueHasOuterWhitespace) }

    @Test func nameOver256BytesAndValueOver8KBAreRejected() {
        #expect(HeaderPolicy.validate(header(String(repeating: "a", count: 257))) == .nameTooLong)
        #expect(HeaderPolicy.validate(header("A", String(repeating: "a", count: 8_193))) == .valueTooLong)
    }

    // MARK: redirects

    @Test(arguments: [301, 302, 303])
    func redirect302BecomesGETWithoutBody(status: Int) throws {
        let old = draft("POST", headers: [header("content-type"), header("X-A")], body: "b")
        let next = try #require(RedirectPolicy.next(from: old, status: status, location: "/next")).draft
        #expect(next.method == "GET")
        #expect(next.body == nil)
        #expect(next.headers.map(\.name) == ["X-A"])
        #expect(next.origin == .redirect(from: old.id))
        #expect(next.id != old.id)
    }

    @Test func redirectOfHEADStaysHEAD() throws {
        #expect(try #require(RedirectPolicy.next(from: draft("HEAD"), status: 302, location: "/n")).draft.method == "HEAD")
    }

    @Test(arguments: [307, 308])
    func redirect307KeepsMethodAndBody(status: Int) throws {
        let next = try #require(RedirectPolicy.next(from: draft("PUT", headers: [header("Content-Type")], body: "b"), status: status, location: "/n")).draft
        #expect(next.method == "PUT")
        #expect(next.body == "b")
        #expect(next.headers.map(\.name) == ["Content-Type"])
    }

    @Test(arguments: ["https://other.example.com/", "http://api.example.com/", "https://api.example.com:8443/", "//other.example.com/x"])
    func crossOriginRedirectDropsAuthorizationCookieAndKeyHeadersAndListsThem(location: String) throws {
        let headers = [header("Authorization"), header("cookie"), header("X-Api-Key"), header("x-api-key"), header("Accept")]
        let next = try #require(RedirectPolicy.next(from: draft(headers: headers), status: 302, location: location))
        #expect(next.draft.headers.map(\.name) == ["Accept"])
        #expect(next.dropped == ["Authorization", "cookie", "X-Api-Key"])
    }

    /// A default port, another case and a final dot are the same origin; a real port change is covered above.
    @Test(arguments: ["/b", "https://api.example.com:443/b", "https://API.example.com./b"])
    func sameOriginRedirectKeepsAllHeaders(location: String) throws {
        let headers = [header("Authorization"), header("Cookie"), header("X-Api-Key")]
        let next = try #require(RedirectPolicy.next(from: draft(headers: headers), status: 302, location: location))
        #expect(next.draft.headers == headers)
        #expect(next.dropped.isEmpty)
    }

    @Test func relativeLocationResolvesAgainstRequestURL() throws {
        func url(_ location: String) throws -> String { try #require(RedirectPolicy.next(from: draft(), status: 302, location: location)).draft.url }
        #expect(try url("/login?n=1") == "https://api.example.com/login?n=1")
        #expect(try url("b") == "https://api.example.com/v1/b")
        #expect(try url("?y=2") == "https://api.example.com/v1/a?y=2")
        #expect(try url("//h.example/x") == "https://h.example/x")
        #expect(try url("/f%2Fx y") == "https://api.example.com/f%2Fx%20y")
        #expect(try url("?a[]=%20&b=5%") == "https://api.example.com/v1/a?a%5B%5D=%20&b=5%25")
        #expect(try url("//bücher.example/a|b%2F") == "https://xn--bcher-kva.example/a%7Cb%2F")
    }

    @Test func redirectsThatCannotBeFollowedGiveNil() {
        for location in ["", " ", "file:///etc/hosts", "javascript:alert(1)", "http://"] {
            #expect(RedirectPolicy.next(from: draft(), status: 302, location: location) == nil)
        }
        for status in [200, 300, 304, 305, 404] { #expect(RedirectPolicy.next(from: draft(), status: status, location: "/a") == nil) }
    }

    // MARK: confirmation and body

    @Test func firstPostToHostNeedsConfirmationSecondDoesNot() {
        var confirmation = SendConfirmation()
        #expect(confirmation.needsConfirmation(method: "POST", host: "192.168.1.1"))
        confirmation.confirmed(host: "192.168.1.1")
        #expect(!confirmation.needsConfirmation(method: "DELETE", host: "192.168.1.1"))
        #expect(confirmation.needsConfirmation(method: "POST", host: "192.168.1.2"))
        confirmation.confirmed(host: "Router.local")
        #expect(!confirmation.needsConfirmation(method: "POST", host: "router.LOCAL."))
    }

    @Test func getNeverNeedsConfirmation() {
        for method in ["GET", "HEAD", "OPTIONS", "get"] { #expect(!SendConfirmation().needsConfirmation(method: method, host: "a")) }
        for method in ["PROPFIND", "post", "PATCH", ""] { #expect(SendConfirmation().needsConfirmation(method: method, host: "a")) }
    }

    @Test func getAndHeadRefuseBody() {
        for method in ["GET", "HEAD", "get"] { #expect(BodyRule.refusesBody(method: method)) }
        for method in ["POST", "DELETE", "OPTIONS"] { #expect(!BodyRule.refusesBody(method: method)) }
    }

    @Test func modelsSurviveJSON() throws {
        let request = draft("POST", headers: [header("A")], body: "b")
        let response = ResponseRecord(status: 200, headers: [], body: Data([0xFF, 0]), bodyLength: 2, bodyTruncated: false, asSentHeaders: [], timing: ResponseTiming(total: 1), finishedAt: Date())
        let entry = HistoryEntry(id: UUID(), sentAt: Date(), request: request, withheld: ["Cookie"], response: response, error: nil, captureStopped: true)
        #expect(try JSONDecoder().decode(HistoryEntry.self, from: JSONEncoder().encode(entry)) == entry)
        for origin in [RequestOrigin.manual, .device(ip: "192.168.1.1", port: 80), .capture(exchangeID: UUID()), .curl, .redirect(from: UUID())] {
            #expect(try JSONDecoder().decode(RequestOrigin.self, from: JSONEncoder().encode(origin)) == origin)
        }
    }
}
