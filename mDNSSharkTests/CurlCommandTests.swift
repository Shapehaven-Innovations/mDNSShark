import Foundation
import Testing
@testable import mDNSShark

@Suite("cURL commands")
struct CurlCommandTests {
    private func parse(_ text: String) throws -> CurlCommand.Parsed { try #require(CurlCommand.parse(text)) }
    private func rows(_ draft: RequestDraft) -> [String] { draft.headers.map { "\($0.name): \($0.value)" } }

    @Test func readsMethodHeadersAndBody() throws {
        let parsed = try parse(#"""
        curl -X PUT 'https://api.example.com/v1/login?x=1' \
          -H 'Content-Type: application/json' \
          -H "X-Quote: a\"b\$c" \
          --data-raw '{"a": "it'\''s"}'
        """#)
        #expect(parsed.draft.method == "PUT")
        #expect(parsed.draft.url == "https://api.example.com/v1/login?x=1")
        #expect(rows(parsed.draft) == ["Content-Type: application/json", "X-Quote: a\"b$c"])
        #expect(parsed.draft.body == #"{"a": "it's"}"#)
        #expect(parsed.draft.origin == .curl)
        #expect(parsed.note == nil)
    }

    @Test func dataMakesAFormPost() throws {
        let draft = try parse("curl https://h/ -d a=1 --data-urlencode 'b=x y&ü'").draft
        #expect(draft.method == "POST")
        #expect(draft.body == "a=1&b=x%20y%26%C3%BC")
        #expect(rows(draft) == ["Content-Type: application/x-www-form-urlencoded"])
        #expect(rows(try parse("curl https://h/ -d x -H 'content-type: text/plain'").draft) == ["content-type: text/plain"])
    }

    @Test func jsonSetsItsHeaders() throws {
        let draft = try parse(#"curl --json '{"a":1}' https://h/"#).draft
        #expect(draft.method == "POST")
        #expect(rows(draft) == ["Content-Type: application/json", "Accept: application/json"])
    }

    @Test func loginAndOtherOptionsBecomeHeaders() throws {
        let draft = try parse("curl -u user:pass -b 'a=1; b=2' -A me -e https://r/ h.example").draft
        #expect(draft.url == "http://h.example")
        #expect(rows(draft) == ["Authorization: Basic dXNlcjpwYXNz", "Cookie: a=1; b=2", "User-Agent: me", "Referer: https://r/"])
        #expect(rows(try parse("curl -u a:b -H 'Authorization: Bearer x' https://h/").draft) == ["Authorization: Bearer x"])
    }

    @Test func getMovesDataToTheQuery() throws {
        let draft = try parse("curl -G 'https://h/s?a=1#top' -d b=2 -d c=3").draft
        #expect(draft.method == "GET")
        #expect(draft.url == "https://h/s?a=1&b=2&c=3#top")
        #expect(draft.body == nil && draft.headers.isEmpty)
        #expect(try parse("curl -I https://h/").draft.method == "HEAD")
    }

    @Test func joinedOptionsAreSplit() throws {
        let parsed = try parse("curl -sSkLXDELETE -HA:1 -o out.txt --max-time 5 https://h/")
        #expect(parsed.draft.method == "DELETE")
        #expect(parsed.draft.url == "https://h/")
        #expect(rows(parsed.draft) == ["A: 1"])
        #expect(parsed.ignored.map { $0.prefix { $0 != " " } } == ["-k", "-L", "-o", "--max-time"])
    }

    @Test func whatNeedsAFileIsNamed() throws {
        let parsed = try parse("curl https://h/ --data-binary @body.bin -b jar.txt")
        #expect(parsed.draft.method == "POST")
        #expect(parsed.draft.body == nil)
        #expect(parsed.ignored == ["the body from the file body.bin", "cookies from the file jar.txt"])
        #expect(try parse("curl https://h/ -F 'photo=@a.jpg'").ignored == ["the form field photo"])
        #expect(try parse("curl https://h/ --data-raw @x").draft.body == "@x")
    }

    @Test func emptyAndRemovedHeaders() throws {
        #expect(rows(try parse("curl https://h/ -d x -H 'Content-Type:' -H 'X-Empty;'").draft) == ["X-Empty: "])
    }

    @Test func framingHeadersArriveTurnedOff() throws {
        #expect(try parse("curl https://h/ -H 'accept-encoding: gzip, zstd' --compressed").draft.headers.map(\.enabled) == [false])
    }

    @Test func browserQuotingIsRead() throws {
        #expect(try parse(#"curl https://h/ --data-raw $'a\nb\u0021\u00fc\ud83d\ude00\'\x41'"#).draft.body == "a\nb!ü😀'A")
        #expect(CurlCommand.parse(#"curl https://h/ -d $'\xff'"#) == nil)
    }

    @Test func onlyTheFirstCommandCounts() throws {
        #expect(try parse("curl https://h/a | jq .").draft.url == "https://h/a")
        #expect(try parse("$ curl https://h/a?x=1&y=2\n{\"reply\": 1}").draft.url == "https://h/a?x=1&y=2")
        #expect(rows(try parse("curl https://h/a\n -H 'A: 1'\n# note").draft) == ["A: 1"])
    }

    @Test func incompleteTextGivesNothing() {
        for text in ["curl 'https://h/", "curl \"https://h/", "curl -X POST", "curl https://h/ -H", "https://h/", "curling https://h/", ""] {
            #expect(CurlCommand.parse(text) == nil, "\(text)")
        }
    }

    @Test func aRequestSurvivesTheRoundTrip() throws {
        let draft = RequestDraft(method: "PATCH", url: "https://h.example/a?b=%20c", headers: [
            HeaderField(name: "A", value: "it's \"$x\" `y` \\"), HeaderField(name: "Empty", value: ""),
            HeaderField(name: "Content-Type", value: "text/plain"), HeaderField(name: "", value: "")
        ], body: "line 1\nit's 'two' é\u{301}\\")
        let parsed = try parse(try #require(CurlCommand.format(draft)))
        #expect(parsed.draft.hasSameContent(as: draft))
        #expect(parsed.ignored.isEmpty)
    }

    @Test func onlyWhatWouldBeSentIsWritten() throws {
        let draft = RequestDraft(method: "GET", url: "https://h/", headers: [HeaderField(name: "Off", value: "1", enabled: false), HeaderField(name: "Host", value: "x")])
        #expect(CurlCommand.format(draft) == "curl -X GET 'https://h/'")
        #expect(CurlCommand.format(RequestDraft(method: "GET", url: "https://")) == nil)
    }
}
