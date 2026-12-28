import Foundation
import Testing
@testable import HTTPExchange

private typealias Object = [String: Any]

@Suite struct HARWriterTests {
    private func log(_ records: [HTTPExchangeRecord], _ detail: HARDetail = .full,
                     bodyText: (HTTPMessageRecord) -> String? = { _ in nil }) throws -> Object {
        let data = try HARWriter.data(records: records, detail: detail, creatorVersion: "2.0", bodyText: bodyText)
        let root = try #require(try JSONSerialization.jsonObject(with: data) as? Object)
        return try #require(root["log"] as? Object)
    }

    private func entry(_ record: HTTPExchangeRecord, _ detail: HARDetail = .full,
                       bodyText: (HTTPMessageRecord) -> String? = { _ in nil }) throws -> Object {
        let entries = try #require(try log([record], detail, bodyText: bodyText)["entries"] as? [Object])
        return try #require(entries.first)
    }

    private let timing = ExchangeTiming(requestHeadAt: fixtureStart, requestEndAt: fixtureStart.addingTimeInterval(0.010),
                                        responseHeadAt: fixtureStart.addingTimeInterval(0.110), responseEndAt: fixtureStart.addingTimeInterval(0.140))

    @Test func fullEntryRoundTripsRequestAndResponse() throws {
        let record = exchange(request: requestMessage("POST", "/v1", headers: [("Content-Type", "text/plain"), ("A", "1")], body: bytes("hi")),
                              response: responseMessage(201, "Created", headers: [("Content-Type", "application/json"), ("Location", "/v1/9")], body: bytes("{}")),
                              timing: timing)
        let log = try log([record])
        #expect(log["version"] as? String == "1.2")
        #expect((log["creator"] as? Object)?["name"] as? String == "mDNSShark")
        #expect((log["creator"] as? Object)?["version"] as? String == "2.0")
        #expect(log["comment"] == nil)

        let entry = try entry(record)
        #expect(entry["startedDateTime"] as? String == "2023-11-14T22:13:20.123Z")
        #expect((entry["cache"] as? Object)?.isEmpty == true)
        let request = try #require(entry["request"] as? Object)
        #expect(request["method"] as? String == "POST")
        #expect(request["url"] as? String == "https://api.example.com/v1")
        #expect(request["httpVersion"] as? String == "HTTP/1.1")
        #expect((request["headers"] as? [Object])?.last?["value"] as? String == "1")
        #expect((request["postData"] as? Object)?["text"] as? String == "hi")
        #expect((request["postData"] as? Object)?["mimeType"] as? String == "text/plain")
        #expect(request["bodySize"] as? Int == 2)
        #expect(request["headersSize"] as? Int == "POST /v1 HTTP/1.1\r\nContent-Type: text/plain\r\nA: 1\r\n\r\n".utf8.count)
        let response = try #require(entry["response"] as? Object)
        #expect(response["status"] as? Int == 201)
        #expect(response["statusText"] as? String == "Created")
        #expect(response["redirectURL"] as? String == "/v1/9")
        let content = try #require(response["content"] as? Object)
        #expect(content["text"] as? String == "{}")
        #expect(content["size"] as? Int == 2)
        #expect(content["encoding"] == nil)

        let timings = try #require(entry["timings"] as? Object)
        #expect(timings["send"] as? Double == 10)
        #expect(timings["wait"] as? Double == 100)
        #expect(timings["receive"] as? Double == 30)
        #expect(timings["comment"] == nil)
        #expect(entry["time"] as? Double == 140)
    }

    @Test func binaryBodiesAreBase64AndDecodedTextWins() throws {
        let raw = Data([0x1F, 0x8B, 0xFF])
        let record = exchange(request: requestMessage("POST", body: raw), response: responseMessage(body: raw))
        let plain = try entry(record)
        let content = (plain["response"] as? Object)?["content"] as? Object
        #expect(content?["text"] as? String == raw.base64EncodedString())
        #expect(content?["encoding"] as? String == "base64")
        #expect(((plain["request"] as? Object)?["postData"] as? Object)?["encoding"] as? String == "base64")
        let decoded = ((try entry(record) { _ in "decoded" })["response"] as? Object)?["content"] as? Object
        #expect(decoded?["text"] as? String == "decoded")
        #expect(decoded?["encoding"] == nil)
    }

    @Test func metadataOnlyHasNoHeaderValuesOrBodies() throws {
        let record = exchange(
            request: requestMessage("POST", "/v1", headers: [("Authorization", "SECRET"), ("Cookie", "a=SECRET"), ("Content-Type", "text/plain; x=SECRET")],
                                    body: bytes("SECRET")),
            response: responseMessage(302, headers: [("Set-Cookie", "b=SECRET"), ("Location", "https://x/SECRET")], body: bytes("SECRET")))
        let data = try HARWriter.data(records: [record], detail: .metadataOnly, creatorVersion: "2.0") { _ in "SECRET" }
        let text = try #require(String(bytes: data, encoding: .utf8))
        #expect(text.contains("SECRET") == false)
        #expect(text.contains(Data("SECRET".utf8).base64EncodedString()) == false)
        #expect(try log([record], .metadataOnly)["comment"] as? String == "metadata only: header values, query values and bodies omitted")
        let entry = try entry(record, .metadataOnly)
        let request = try #require(entry["request"] as? Object)
        #expect((request["headers"] as? [Object])?.map { $0["name"] as? String } == ["Authorization", "Cookie", "Content-Type"])
        #expect((request["headers"] as? [Object])?.allSatisfy { $0["value"] as? String == "" } == true)
        #expect((request["cookies"] as? [Object])?.isEmpty == true)
        #expect(request["bodySize"] as? Int == 6)
        #expect(((entry["response"] as? Object)?["content"] as? Object)?["size"] as? Int == 6)
    }

    @Test func metadataOnlyKeepsQueryNamesWithoutValues() throws {
        func request(_ target: String) throws -> Object {
            let record = exchange(request: requestMessage("GET", target, headers: [("Referer", "https://x/?t=SECRET")]),
                                  response: responseMessage(302, headers: [("Location", "/cb?code=SECRET")]))
            let data = try HARWriter.data(records: [record], detail: .metadataOnly, creatorVersion: "2.0") { _ in nil }
            #expect(String(bytes: data, encoding: .utf8)?.contains("SECRET") == false, "\(target)")
            return try #require(try entry(record, .metadataOnly)["request"] as? Object)
        }
        let plain = try request("/v1/me?token=SECRET&page=SECRET=2&a%20b=SECRET&empty=#SECRET")
        #expect(plain["url"] as? String == "https://api.example.com/v1/me?token=&page=&a%20b=&empty=")
        #expect(plain["queryString"] as? [[String: String]] == ["token", "page", "a b", "empty"].map { ["name": $0, "value": ""] })
        #expect(try request("http://user:SECRET@other.example:8080/a@b?k=SECRET")["url"] as? String == "http://other.example:8080/a@b?k=")
        // Text without "=" can be a value just as well as a name.
        #expect(try request("/v1?SECRET")["url"] as? String == "https://api.example.com/v1")
        #expect(try request("/v1#SECRET")["url"] as? String == "https://api.example.com/v1")
        #expect(try request("/plain")["url"] as? String == "https://api.example.com/plain")
    }

    @Test func streamWritesOneRecordAtATime() throws {
        let records = (0..<50).map { exchange(request: requestMessage("GET", "/\($0)"), response: responseMessage(body: Data(repeating: 65, count: 10_000))) }
        for detail in [HARDetail.full, .metadataOnly] {
            var pieces: [Data] = []
            var writer = try HARStreamWriter(detail: detail, creatorVersion: "2.0", bodyText: { _ in nil }, output: { pieces.append($0) })
            for record in records + [exchange(request: nil)] { try writer.append(record) }
            try writer.finish()
            #expect(pieces.count == 52)
            #expect(pieces.allSatisfy { $0.count < 12_000 })
            let root = try JSONSerialization.jsonObject(with: pieces.reduce(Data(), +)) as? [String: Object]
            #expect((root?["log"]?["entries"] as? [Object])?.count == 50)
        }
        let empty = try log([])
        #expect((empty["entries"] as? [Object])?.isEmpty == true)
    }

    @Test func queryStringAndCookiesAreParsed() throws {
        let record = exchange(
            request: requestMessage("GET", "/s?q=a%20b&flag&bad=%zz&x=1=2#frag", headers: [("Cookie", "a=1; b=x=y"), ("cookie", "c=3")]),
            response: responseMessage(headers: [
                ("Set-Cookie", "id=9; Path=/; Domain=example.com; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; HttpOnly"), ("Set-Cookie", "t=1")
            ]))
        let entry = try entry(record)
        let request = try #require(entry["request"] as? Object)
        let query = try #require(request["queryString"] as? [[String: String]])
        #expect(query == [["name": "q", "value": "a b"], ["name": "flag", "value": ""], ["name": "bad", "value": "%zz"], ["name": "x", "value": "1=2"]])
        let cookies = try #require(request["cookies"] as? [[String: String]])
        #expect(cookies == [["name": "a", "value": "1"], ["name": "b", "value": "x=y"], ["name": "c", "value": "3"]])
        let set = try #require((entry["response"] as? Object)?["cookies"] as? [Object])
        #expect(set.count == 2)
        #expect(set.first?["name"] as? String == "id")
        #expect(set.first?["path"] as? String == "/")
        #expect(set.first?["domain"] as? String == "example.com")
        #expect(set.first?["expires"] as? String == "2026-10-21T07:28:00.000Z")
        #expect(set.first?["secure"] as? Bool == true)
        #expect(set.first?["httpOnly"] as? Bool == true)
    }

    @Test func truncatedBodyKeepsTrueSize() throws {
        let cut = exchange(response: responseMessage(body: bytes("abc"), bodyLength: 5_000, truncated: true))
        let content = (try entry(cut)["response"] as? Object)?["content"] as? Object
        #expect(content?["size"] as? Int == 5_000)
        #expect(content?["text"] as? String == "abc")
        #expect(content?["comment"] as? String == "truncated")
        let off = exchange(request: requestMessage("POST", body: nil, bodyLength: 7), response: responseMessage(body: nil, bodyLength: 9))
        let entry = try entry(off)
        #expect(((entry["response"] as? Object)?["content"] as? Object)?["comment"] as? String == "not recorded")
        #expect(((entry["request"] as? Object)?["postData"] as? Object)?["comment"] as? String == "not recorded")
    }

    @Test func recordsWithoutRequestAreSkipped() throws {
        let entries = try log([exchange(request: nil, closeReason: .failed("x")), exchange()])["entries"] as? [Object]
        #expect(entries?.count == 1)
        #expect((try log([])["entries"] as? [Object])?.isEmpty == true)
    }

    /// HAR 1.2 allows -1 only for blocked, dns, connect and ssl.
    @Test func missingTimingsAreZeroWithAComment() throws {
        let pending = exchange(response: nil, timing: ExchangeTiming(requestHeadAt: fixtureStart, requestEndAt: fixtureStart.addingTimeInterval(0.025)))
        let entry = try entry(pending)
        let timings = try #require(entry["timings"] as? Object)
        #expect(timings["send"] as? Double == 25)
        #expect(timings["wait"] as? Double == 0)
        #expect(timings["receive"] as? Double == 0)
        for name in ["blocked", "dns", "connect", "ssl"] { #expect(timings[name] as? Double == -1) }
        #expect(timings["comment"] as? String == "unknown, written as 0: wait, receive")
        #expect(entry["time"] as? Double == 25)
        #expect((entry["response"] as? Object)?["status"] as? Int == 0)
    }

    @Test func clockStepsNeverGiveNegativeTimings() throws {
        let odd = ExchangeTiming(requestHeadAt: fixtureStart, requestEndAt: fixtureStart.addingTimeInterval(5),
                                 responseHeadAt: fixtureStart.addingTimeInterval(1), responseEndAt: fixtureStart)
        let timings = try #require(try entry(exchange(timing: odd))["timings"] as? Object)
        #expect(timings["wait"] as? Double == 0)
        #expect(timings["receive"] as? Double == 0)
    }
}
