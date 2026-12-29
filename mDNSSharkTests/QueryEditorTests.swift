import Foundation
import HTTPExchange
import Testing
@testable import mDNSShark

@Suite("Query rows and request building")
struct QueryEditorTests {
    private func rows(_ url: String) -> [[String]] { QueryEditor.items(from: url).map { [$0.name, $0.value] } }

    private func buildError(_ draft: RequestDraft, blocked: Set<String> = []) -> QueryEditor.BuildError? {
        do { _ = try QueryEditor.buildRequest(draft, blockedAddresses: blocked); return nil } catch { return error as? QueryEditor.BuildError }
    }

    @Test func itemsDecodePercentEncoding() {
        #expect(rows("https://h/p?q=a%20b&n=%C3%A9&flag&e=&eq=a=b") == [["q", "a b"], ["n", "é"], ["flag", ""], ["e", ""], ["eq", "a=b"]])
        #expect(rows("https://h/p#f?x=1").isEmpty)
        // A plus sign and a broken escape are shown as typed.
        #expect(rows("https://h/?a=1+2&b=%zz") == [["a", "1+2"], ["b", "%zz"]])
    }

    @Test func applyPreservesPathAndFragment() {
        #expect(QueryEditor.apply([HeaderField(name: "a", value: "1")], to: "https://H/p%2Fq#frag?no") == "https://H/p%2Fq?a=1#frag?no")
        #expect(QueryEditor.apply([], to: "https://h/p?a=1#f") == "https://h/p#f")
    }

    @Test func applyReEncodesSpacesAndAmpersands() {
        #expect(QueryEditor.apply([HeaderField(name: "a b", value: "c&d=e+f#é")], to: "https://h/") == "https://h/?a%20b=c%26d%3De%2Bf%23%C3%A9")
    }

    @Test(arguments: ["https://h/p?q=a%20b&x=%7e+1&flag&&e=#f", "https://h/?", "https://h", "half typed?a=%zz", ""])
    func untouchedURLIsReturnedByteForByte(url: String) { #expect(QueryEditor.apply(QueryEditor.items(from: url), to: url) == url) }

    @Test func changingOneRowKeepsTheEncodingOfTheOthers() {
        let url = "https://h/?a=1+2&flag&c=%7e&d=x"
        var items = QueryEditor.items(from: url)
        items[3].value = "y z"
        #expect(QueryEditor.apply(items, to: url) == "https://h/?a=1+2&flag&c=%7e&d=y%20z")
    }

    @Test func disabledAndBlankRowsAreLeftOut() {
        let items = [HeaderField(name: "a", value: "1", enabled: false), HeaderField(name: "", value: ""), HeaderField(name: "b", value: "2")]
        #expect(QueryEditor.apply(items, to: "https://h/") == "https://h/?b=2")
    }

    @Test func buildRequestSkipsReservedHeaders() throws {
        let headers = [HeaderField(name: "Host", value: "x"), HeaderField(name: "content-length", value: "9"), HeaderField(name: "X-A", value: "1"),
                       HeaderField(name: "x-a", value: "2"), HeaderField(name: "X-Off", value: "1", enabled: false)]
        let request = try QueryEditor.buildRequest(RequestDraft(method: "GET", url: "https://example.com/", headers: headers), blockedAddresses: [])
        #expect(request.allHTTPHeaderFields?.count == 1)
        #expect(request.value(forHTTPHeaderField: "X-A") == "1,2")
    }

    @Test func buildRequestSetsBodyAndMethod() throws {
        let draft = RequestDraft(method: "post", url: " https://example.com/a%2Fb?q=1 ", body: "é")
        let request = try QueryEditor.buildRequest(draft, blockedAddresses: [])
        #expect(request.httpMethod == "POST")
        #expect(request.httpBody == Data("é".utf8))
        #expect(request.url?.absoluteString == "https://example.com/a%2Fb?q=1")
        #expect(!request.httpShouldHandleCookies)
        #expect(request.cachePolicy == .reloadIgnoringLocalCacheData)
        #expect(request.timeoutInterval == 30)
    }

    @Test func buildRequestRefusesWhatThePoliciesRefuse() {
        let bad = HeaderField(name: "A", value: "a\r\nX-Injected: 1")
        #expect(buildError(RequestDraft(method: "GET", url: "https://h/", headers: [bad])) == .invalidHeader(id: bad.id, .valueHasLineBreak))
        #expect(buildError(RequestDraft(method: "GET X", url: "https://h/")) == .invalidMethod)
        #expect(buildError(RequestDraft(method: "", url: "https://h/")) == .invalidMethod)
        #expect(buildError(RequestDraft(method: "GET", url: "https://h/", body: "b")) == .bodyNotAllowed(method: "GET"))
        #expect(buildError(RequestDraft(method: "GET", url: "https://h/", body: "")) == nil)
        #expect(buildError(RequestDraft(method: "GET", url: "http://example.com/")) == .target(.plainHTTPToPublicHost))
        #expect(buildError(RequestDraft(method: "GET", url: "http://3232235777/"), blocked: ["192.168.1.1"]) == .target(.paymentOrRoadside))
    }
}
