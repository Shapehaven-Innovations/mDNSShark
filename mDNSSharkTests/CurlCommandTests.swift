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

    @Test func valuesOfOtherOptionsAreNotTheAddress() throws {
        for text in ["curl --proto =http --tlsv1.2 -sSf https://h/", "curl --keepalive-time 2 https://h/", "curl --doh-url https://dns.example/ https://h/",
                     "curl --not-known-yet 5 https://h/"] {
            #expect(try parse(text).draft.url == "https://h/", "\(text)")
        }
        #expect(try parse("curl 'h/r?u=https://x'").draft.url == "http://h/r?u=https://x")
    }

    @Test func repeatedOptionsWorkAsInCurl() throws {
        let draft = try parse("curl https://h/ -b a=1 -b b=2 -A one -A two -u a:1 -u b:2").draft
        #expect(rows(draft) == ["Cookie: a=1; b=2", "User-Agent: two", "Authorization: Basic Yjoy"])
    }

    @Test func aDigestLoginIsNotSentAsBasic() throws {
        let parsed = try parse("curl --digest -u user:pass https://h/")
        #expect(parsed.draft.headers.isEmpty)
        #expect(parsed.note?.contains("--digest") == true)
    }

    @Test func whatAShellWouldFillInIsNamed() throws {
        let parsed = try parse(#"curl "https://h/${ID}?a=$(date)" -H "Authorization: Bearer $TOKEN" -H 'X: $not' -H "Y: \$no""#)
        #expect(parsed.ignored.map { $0.prefix { $0 != " " } } == ["${ID}", "the", "$TOKEN"])
        #expect(rows(parsed.draft).first == "Authorization: Bearer $TOKEN")
    }

    @Test func redirectionsAreSkipped() throws {
        for text in ["curl https://h/ >/dev/null -H 'A: 1'", "curl https://h/ 2>&1 -H 'A: 1'", "curl https://h/ &> out -H 'A: 1'", "curl https://h/ > out 2> err -H 'A: 1'"] {
            let parsed = try parse(text)
            #expect(rows(parsed.draft) == ["A: 1"], "\(text)")
            #expect(parsed.ignored.isEmpty, "\(text)")
        }
    }

    @Test func aQuotedWordBeforeARedirectionStays() throws {
        let draft = try parse("curl https://h/ -d ''>out.txt -H 'A: 1' -H 'Content-Type: a/b'").draft
        #expect(rows(draft) == ["A: 1", "Content-Type: a/b"])
        #expect(try parse(#"curl https://h/ -d "5">x"#).draft.body == "5")
        #expect(try parse(#"curl https://h/ -d \2>x"#).draft.body == "2")
        #expect(try parse("curl https://h/ -d $'5'>x").draft.body == "5")
    }

    @Test(.timeLimit(.minutes(1))) func openPatternsDoNotHang() throws {
        for (open, inside) in [("{", ","), ("[", "-")] {
            let url = "https://h/" + String(repeating: open, count: 20_000) + String(repeating: inside, count: 20_000)
            #expect(try parse("curl '\(url)'").draft.url == url)
        }
    }

    @Test func addressPatternsAreNamed() throws {
        #expect(try parse("curl 'https://h/f[name]=x{a}/[a-z]'").note != nil)
        #expect(try parse("curl 'https://h/f[name]=x{a}'").note == nil)
        #expect(try parse("curl 'https://h/[1-2]'").note != nil)
        #expect(try parse("curl 'https://h/{a,b}'").note != nil)
        #expect(try parse("curl -g 'https://h/{a,b}'").note == nil)
        #expect(try parse("curl 'http://[fd00::1]/'").note == nil)
    }

    @Test(.timeLimit(.minutes(1))) func longTextIsReadOrRefused() throws {
        #expect(try parse("curl https://h/ -d " + String(repeating: "a", count: 900_000)).draft.body?.count == 900_000)
        #expect(CurlCommand.parse("curl https://h/ -d " + String(repeating: "a", count: 2 << 20)) == nil)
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
        #expect(CurlCommand.format(RequestDraft(method: "put", url: "https://h/")) == "curl -X PUT 'https://h/'")
        #expect(CurlCommand.format(RequestDraft(method: "GET", url: "https://")) == nil)
    }
}
