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
        #expect(QueryEditor.apply([QueryRow(name: "a", value: "1")], to: "https://H/p%2Fq#frag?no") == "https://H/p%2Fq?a=1#frag?no")
        #expect(QueryEditor.apply([], to: "https://h/p?a=1#f") == "https://h/p#f")
    }

    @Test func applyReEncodesSpacesAndAmpersands() {
        #expect(QueryEditor.apply([QueryRow(name: "a b", value: "c&d=e+f#é")], to: "https://h/") == "https://h/?a%20b=c%26d%3De%2Bf%23%C3%A9")
    }

    @Test(arguments: ["https://h/p?q=a%20b&x=%7e+1&flag&&e=#f", "https://h/?", "https://h", "half typed?a=%zz", "", "https://h/?=&a=1", "https://h/?=", "https://h/?q=caf%E9&%E9"])
    func untouchedURLIsReturnedByteForByte(url: String) { #expect(QueryEditor.apply(QueryEditor.items(from: url), to: url) == url) }

    @Test(arguments: ["https://h/?x=1&&e=", "https://h/?", "https://h/p#f"])
    func addingABlankRowChangesNothing(url: String) {
        #expect(QueryEditor.apply(QueryEditor.items(from: url) + [QueryRow(name: "", value: "")], to: url) == url)
    }

    /// A combining accent joins the delimiter before it into one character on screen.
    @Test func delimitersBeforeACombiningMarkStillCount() throws {
        #expect(rows("https://h/p?\u{301}a=\u{301}1&\u{301}b=2#\u{301}f") == [["\u{301}a", "\u{301}1"], ["\u{301}b", "2"]])
        let request = try QueryEditor.buildRequest(RequestDraft(method: "GET", url: "https://h/\u{301}?\u{301}a#\u{301}"), blockedAddresses: [])
        #expect(request.url?.absoluteString == "https://h/%CC%81?%CC%81a#%CC%81")
    }

    @Test func changingOneRowKeepsTheEncodingOfTheOthers() {
        let url = "https://h/?a=1+2&flag&c=%7e&d=x"
        var items = QueryEditor.items(from: url)
        items[3].value = "y z"
        #expect(QueryEditor.apply(items, to: url) == "https://h/?a=1+2&flag&c=%7e&d=y%20z")
    }

    private func edit(_ url: String, _ change: (inout [QueryRow]) -> Void) -> String {
        var rows = QueryEditor.items(from: url)
        change(&rows)
        return QueryEditor.apply(rows, to: url)
    }

    @Test func editingOneHalfLeavesTheOtherAsTyped() {
        #expect(edit("https://h/?q=caf%E9") { $0[0].name = "r" } == "https://h/?r=caf%E9")
        #expect(edit("https://h/?q=a+b") { $0[0].name = "r" } == "https://h/?r=a+b")
        #expect(edit("https://h/?%7eq=1") { $0[0].value = "2" } == "https://h/?%7eq=2")
        #expect(edit("https://h/?flag") { $0[0].name = "f" } == "https://h/?f")
        #expect(edit("https://h/?flag") { $0[0].value = "1" } == "https://h/?flag=1")
    }

    @Test func editingInsideAValueLeavesTheRestOfItAsTyped() {
        #expect(edit("https://h/?q=a+b%2Bc%7e") { $0[0].value = "a+b+c~d" } == "https://h/?q=a+b%2Bc%7ed")
        #expect(edit("https://h/?q=%C3%A9x%7e") { $0[0].value = "éyz~" } == "https://h/?q=%C3%A9yz%7e")
        #expect(edit("https://h/?q=caf%E9") { $0[0].value = "caf%E9 s" } == "https://h/?q=caf%E9%20s")
        #expect(edit("https://h/?q=caf%E9") { $0[0].value = "caf%E8" } == "https://h/?q=caf%E8")
        #expect(edit("https://h/?q=aaa") { $0[0].value = "aa" } == "https://h/?q=aa")
        #expect(edit("https://h/?q=100%25") { $0[0].value = "50%" } == "https://h/?q=50%25")
        #expect(edit("https://h/?q=a%20b") { $0[0].value = "" } == "https://h/?q=")
        #expect(edit("https://h/?q=x%0D%0Ay") { $0[0].value = "x\r\nz" } == "https://h/?q=x%0D%0Az")
    }

    /// A new plus sign follows the plus signs already typed in that value; without one it is a literal plus.
    @Test func newPlusSignFollowsTheTypedOnes() {
        #expect(edit("https://h/?q=a+b") { $0[0].value = "a+b+c" } == "https://h/?q=a+b+c")
        #expect(edit("https://h/?q=a") { $0[0].value = "a+b" } == "https://h/?q=a%2Bb")
        #expect(edit("https://h/?q=a%2Bb") { $0[0].value = "a+b+c" } == "https://h/?q=a%2Bb%2Bc")
    }

    /// The two q rows look the same on screen but are different bytes.
    @Test func addDeleteDisableAndReorderLeaveOtherRowsAsTyped() {
        let url = "https://h/?q=a+b&q=a%2Bb&=&flag#f"
        #expect(edit(url) { $0.remove(at: 0) } == "https://h/?q=a%2Bb&=&flag#f")
        #expect(edit(url) { $0.swapAt(0, 1) } == "https://h/?q=a%2Bb&q=a+b&=&flag#f")
        #expect(edit(url) { $0[0].enabled = false } == "https://h/?q=a%2Bb&=&flag#f")
        #expect(edit(url) { $0.insert(QueryRow(name: "n", value: ""), at: 1) } == "https://h/?q=a+b&n=&q=a%2Bb&=&flag#f")
        #expect(edit(url) { $0[3].name = "" } == "https://h/?q=a+b&q=a%2Bb&=#f")
        var rows = QueryEditor.items(from: url)
        rows[1].enabled = false
        let shorter = QueryEditor.apply(rows, to: url)
        rows[1].enabled = true
        #expect(QueryEditor.apply(rows, to: shorter) == url)
    }

    @Test func disabledAndBlankRowsAreLeftOut() {
        let items = [QueryRow(name: "a", value: "1", enabled: false), QueryRow(name: "", value: ""), QueryRow(name: "b", value: "2")]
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

    @Test(arguments: [
        ("https://h/?ids[]=1&n=a%20b", "https://h/?ids%5B%5D=1&n=a%20b"), ("https://h/a|b%2Fc", "https://h/a%7Cb%2Fc"),
        ("https://h/?a=100%&b=%zz&c=%4&d=%41", "https://h/?a=100%25&b=%25zz&c=%254&d=%41"), ("https://h/é?q=ü#x y#z", "https://h/%C3%A9?q=%C3%BC#x%20y%23z"),
        ("https://bücher.example/a b%20c", "https://xn--bcher-kva.example/a%20b%20c"), ("https://u:p%40 x@h/", "https://u:p%40%20x@h/"),
        ("https://h/a:b@c;d?x=/?:@!$&'()*+,;=", "https://h/a:b@c;d?x=/?:@!$&'()*+,;="), ("https://h/%zz%C3%A9 ", "https://h/%25zz%C3%A9")
    ])
    func validEscapesAreSentAsTyped(typed: String, sent: String) throws {
        let request = try QueryEditor.buildRequest(RequestDraft(method: "GET", url: typed), blockedAddresses: [])
        #expect(request.url?.absoluteString == sent)
        #expect(RequestURL.parse(sent)?.absoluteString == sent)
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
