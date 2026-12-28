import Foundation
import Testing
@testable import HTTPExchange

private typealias Event = HTTP1MessageParser.Event

private func completed(_ events: [Event]) -> [HTTPMessageRecord] {
    events.compactMap { if case .complete(let message) = $0 { return message } else { return nil } }
}

private func notes(_ events: [Event]) -> [ProtocolNote] {
    events.compactMap { if case .notHTTP(let note) = $0 { return note } else { return nil } }
}

private func parse(_ role: HTTP1MessageParser.Role, _ text: String, limits: ExchangeLimits = .standard,
                   method: String? = nil) -> [Event] {
    var parser = HTTP1MessageParser(role: role, limits: limits)
    return parser.feed(bytes(text), requestMethod: method)
}

@Suite struct HTTP1MessageParserTests {
    @Test func contentLengthBodyCompletesExactly() throws {
        let events = parse(.request, "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello")
        #expect(events.count == 3)
        guard case .head(let head) = events.first else { Issue.record("no head"); return }
        #expect(head.startLine == .request(method: "POST", target: "/", version: "HTTP/1.1"))
        #expect(head.complete == false)
        let message = try #require(completed(events).first)
        #expect(message.body == bytes("hello"))
        #expect(message.bodyLength == 5)
        #expect(message.complete)
    }

    @Test func chunkedBodyWithTrailersIsDechunked() throws {
        let events = parse(.response, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=\"a\"\r\nhello\r\n0\r\nX-T: 1\r\n\r\n")
        let message = try #require(completed(events).first)
        #expect(message.body == bytes("hello"))
        #expect(message.headers.last == HTTPHeaderField(name: "X-T", value: "1"))
        #expect(message.headers.first == HTTPHeaderField(name: "Transfer-Encoding", value: "chunked"))
    }

    @Test func chunkedWinsOverContentLength() {
        let events = parse(.response, "HTTP/1.1 200 OK\r\nContent-Length: nonsense\r\nTransfer-Encoding: Chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
        #expect(completed(events).first?.body == bytes("abc"))
    }

    @Test func compressedThenChunkedKeepsTheCompressedBytes() {
        let events = parse(.response, "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
        #expect(completed(events).first?.body == bytes("abc"))
    }

    @Test func headResponseHasNoBody() {
        let events = parse(.response, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", method: "HEAD")
        #expect(completed(events).first?.bodyLength == 0)
        #expect(completed(events).first?.complete == true)
    }

    @Test func methodChangesPerMessageOnKeepAlive() {
        var parser = HTTP1MessageParser(role: .response, limits: .standard)
        let head = bytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
        #expect(completed(parser.feed(head, requestMethod: "HEAD")).count == 1)
        #expect(completed(parser.feed(head + bytes("hell"), requestMethod: "GET")).isEmpty)
        #expect(completed(parser.feed(bytes("o"), requestMethod: "GET")).first?.body == bytes("hello"))
    }

    @Test(arguments: [100, 204, 304]) func noBodyStatusesCompleteAtHead(status: Int) {
        let events = parse(.response, "HTTP/1.1 \(status) X\r\nContent-Length: 10\r\nTransfer-Encoding: chunked\r\n\r\n")
        #expect(completed(events).first?.status == status)
        #expect(completed(events).first?.bodyLength == 0)
        #expect(notes(events).isEmpty)
    }

    @Test func closeDelimitedResponseEndsAtFinish() throws {
        for clean in [true, false] {
            var parser = HTTP1MessageParser(role: .response, limits: .standard)
            #expect(completed(parser.feed(bytes("HTTP/1.0 200 OK\r\n\r\nsome "))).isEmpty)
            #expect(parser.feed(bytes("body")) == [.bodyProgress])
            let finished = parser.finish(closedCleanly: clean)
            let message = try #require(finished)
            #expect(message.body == bytes("some body"))
            #expect(message.complete == clean)
            #expect(parser.finish(closedCleanly: true) == nil)
            #expect(parser.feed(bytes("HTTP/1.1 204 X\r\n\r\n")).isEmpty)
        }
    }

    @Test func cleanCloseInsideAKnownLengthIsStillIncomplete() {
        for head in ["Content-Length: 10\r\n\r\nabc", "Transfer-Encoding: chunked\r\n\r\n5\r\nabc", "X: 1\r\nCut"] {
            var parser = HTTP1MessageParser(role: .response, limits: .standard)
            _ = parser.feed(bytes("HTTP/1.1 200 OK\r\n" + head))
            #expect(parser.finish(closedCleanly: true)?.complete == false)
        }
    }

    @Test(arguments: ["zz\r\n", "\r\n", "-5\r\n", "+5\r\n", "0x5\r\n", "5 5\r\n", "8000000000000000\r\n",
                      "ffffffffffffffffffffffff\r\n", "3\r\nabcd\r\n", "3\r\nabc\rX"])
    func malformedChunkSizeEndsAsIncomplete(chunk: String) {
        var parser = HTTP1MessageParser(role: .response, limits: .standard)
        let events = parser.feed(bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk))
        #expect(notes(events) == [.framingError])
        #expect(completed(events).isEmpty)
        #expect(parser.feed(bytes("0\r\n\r\nHTTP/1.1 200 OK\r\n\r\n")).isEmpty)
        #expect(parser.finish(closedCleanly: true)?.complete == false)
    }

    @Test func hugeButValidSizesOnlyCount() {
        for framing in ["Transfer-Encoding: chunked\r\n\r\n7fffffffffffffff\r\n", "Content-Length: 9223372036854775807\r\n\r\n"] {
            var parser = HTTP1MessageParser(role: .response, limits: .standard)
            #expect(notes(parser.feed(bytes("HTTP/1.1 200 OK\r\n" + framing + "abc"))).isEmpty)
            let message = parser.finish(closedCleanly: true)
            #expect(message?.bodyLength == 3)
            #expect(message?.complete == false)
        }
    }

    @Test(arguments: ["-1", "+5", "5a", "", "0x10", "5 5", "9223372036854775808", "99999999999999999999999999", "5, 6", "5,",
                      "\u{0665}"])
    func badContentLengthIsAFramingError(value: String) {
        let events = parse(.request, "POST / HTTP/1.1\r\nContent-Length: \(value)\r\n\r\nhello")
        #expect(notes(events) == [.framingError])
        #expect(completed(events).isEmpty)
    }

    @Test func duplicateContentLengthsMustAgree() {
        let same = parse(.request, "POST / HTTP/1.1\r\nContent-Length: 5\r\ncontent-length: 5, 5\r\n\r\nhello")
        #expect(completed(same).first?.body == bytes("hello"))
        let different = parse(.request, "POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!")
        #expect(notes(different) == [.framingError])
    }

    @Test(arguments: ["gzip", "chunked, gzip", "chunked, chunked", "", "identity"])
    func unsupportedTransferEncodingEndsAsIncomplete(value: String) {
        var parser = HTTP1MessageParser(role: .response, limits: .standard)
        let events = parser.feed(bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: \(value)\r\n\r\nabc"))
        #expect(notes(events) == [.framingError])
        let partial = parser.finish(closedCleanly: true)
        #expect(partial?.status == 200)
        #expect(partial?.complete == false)
    }

    @Test func splitAtEveryByteGivesSameMessage() throws {
        let filler = String(repeating: "x", count: 150)
        let fixture = bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Fold: a\r\n b\r\n\r\n5\r\nhello\r\n96;e=1\r\n\(filler)\r\n0\r\nX-T: 1\r\n\r\n")
        var whole = HTTP1MessageParser(role: .response, limits: .standard)
        let expected = try #require(completed(whole.feed(fixture)).first)
        #expect(expected.bodyLength == 155)
        for index in 0...fixture.count {
            var parser = HTTP1MessageParser(role: .response, limits: .standard)
            let events = parser.feed(fixture.prefix(index)) + parser.feed(fixture.dropFirst(index))
            #expect(completed(events) == [expected])
        }
    }

    @Test func bodyCapTruncatesButCounts() throws {
        var limits = ExchangeLimits.standard
        limits.maxResponseBody = 1024
        let events = parse(.response, "HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n" + String(repeating: "a", count: 300_000), limits: limits)
        let message = try #require(completed(events).first)
        #expect(message.body?.count == 1024)
        #expect(message.bodyLength == 300_000)
        #expect(message.bodyTruncated)
        #expect(message.complete)
    }

    @Test func bodyOfExactlyTheCapIsNotTruncated() {
        var limits = ExchangeLimits.standard
        limits.maxRequestBody = 5
        let message = completed(parse(.request, "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello", limits: limits)).first
        #expect(message?.bodyTruncated == false)
        #expect(message?.body == bytes("hello"))
    }

    @Test func bodiesOffKeepsLengthOnly() throws {
        var limits = ExchangeLimits.standard
        limits.captureResponseBodies = false
        let message = try #require(completed(parse(.response, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", limits: limits)).first)
        #expect(message.body == nil)
        #expect(message.bodyLength == 5)
        #expect(message.bodyTruncated == false)
        #expect(message.complete)
        #expect(completed(parse(.request, "POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi", limits: limits)).first?.body == bytes("hi"))
    }

    @Test func headTooLargeStops() {
        var parser = HTTP1MessageParser(role: .request, limits: .standard)
        let events = parser.feed(bytes("GET / HTTP/1.1\r\nA: " + String(repeating: "a", count: 70_000)))
        #expect(events == [.notHTTP(.headTooLarge)])
        #expect(parser.bufferedBytes < 1_000)
        #expect(parser.finish(closedCleanly: false)?.target == "/")
    }

    @Test func tooManyHeaderFieldsStop() {
        let many = String(repeating: "a:\n", count: 5_000)
        #expect(parse(.request, "GET / HTTP/1.1\n" + many) == [.notHTTP(.headTooLarge)])
    }

    @Test func oversizedTrailersAndChunkLinesStop() {
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        #expect(notes(parse(.response, head + "0\r\nA: " + String(repeating: "a", count: 70_000))) == [.headTooLarge])
        #expect(notes(parse(.response, head + "5;" + String(repeating: "a", count: 70_000))) == [.framingError])
        #expect(notes(parse(.response, head + String(repeating: "0", count: 70_000))) == [.framingError])
    }

    @Test func endlessBlankLinesBeforeAStartLineStop() {
        #expect(parse(.request, String(repeating: "\r\n", count: 10_000)) == [.notHTTP(.notHTTP1)])
    }

    @Test func blankLinesBetweenMessagesAreSkipped() {
        #expect(completed(parse(.request, "\r\nGET /a HTTP/1.1\r\n\r\n\r\n\nGET /b HTTP/1.1\r\n\r\n")).map(\.target) == ["/a", "/b"])
    }

    @Test func http2PrefaceIsRecognised() {
        #expect(parse(.request, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") == [.notHTTP(.http2Preface)])
        var parser = HTTP1MessageParser(role: .request, limits: .standard)
        #expect(bytes("PRI * HTTP/2.0\r\n").flatMap { parser.feed(Data([$0])) } == [.notHTTP(.http2Preface)])
    }

    @Test(arguments: ["\u{10}\u{0C}MQTT", "hello\r\n", "GET /\r\n", "GET  / HTTP/1.1\r\n", "GET / HTTP/2.0\r\n", "GET / HTTP/1.1x\r\n", " \r\n"])
    func garbageIsNotHTTP1(text: String) {
        #expect(parse(.request, text) == [.notHTTP(.notHTTP1)])
        #expect(parse(.request, "A" + String(repeating: "B", count: 9_000)) == [.notHTTP(.notHTTP1)])
    }

    @Test(arguments: ["220 smtp ready\r\n", "HTTP/1.1 20 OK\r\n", "HTTP/1.1 2000 OK\r\n", "HTTP/1.1 -20 OK\r\n", "HTTP/1.1 099 X\r\n", "HTTP/2 200\r\n"])
    func garbageIsNotAResponse(text: String) {
        #expect(parse(.response, text) == [.notHTTP(.notHTTP1)])
    }

    @Test func statusLineWithoutReasonIsAccepted() {
        for line in ["HTTP/1.1 204", "HTTP/1.1 204 "] {
            #expect(completed(parse(.response, line + "\r\n\r\n")).first?.startLine == .response(status: 204, reason: "", version: "HTTP/1.1"))
        }
    }

    @Test func bareLineFeedsAndLatin1AreAccepted() {
        var parser = HTTP1MessageParser(role: .request, limits: .standard)
        let events = parser.feed(bytes("GET / HTTP/1.1\nA: ") + Data([0xE9]) + bytes("\nno colon\n\n"))
        #expect(completed(events).first?.headers == fields([("A", "\u{E9}"), ("no colon", "")]))
    }

    @Test func websocketUpgradeStopsParsing() {
        var request = HTTP1MessageParser(role: .request, limits: .standard)
        #expect(completed(request.feed(bytes("GET /ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n"))).count == 1)
        var response = HTTP1MessageParser(role: .response, limits: .standard)
        let events = response.feed(bytes("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n") + Data([0x81, 1, 65]), requestMethod: "GET")
        #expect(completed(events).first?.status == 101)
        #expect(events.last == .upgraded)
        #expect(response.feed(Data([0x81, 1, 65])).isEmpty)
        #expect(response.finish(closedCleanly: true) == nil)
    }

    @Test func successfulConnectBecomesATunnel() {
        #expect(parse(.response, "HTTP/1.1 200 OK\r\n\r\nraw", method: "CONNECT").last == .upgraded)
    }

    @Test func profilePicksSmallUnder24MiB() {
        #expect(ExchangeLimits.profile(availableMemory: (24 << 20) - 1) == .small)
        #expect(ExchangeLimits.profile(availableMemory: 24 << 20) == .standard)
    }

    @Test func profilePicksSmallForZero() {
        #expect(ExchangeLimits.profile(availableMemory: 0) == .small)
        #expect(ExchangeLimits.profile(availableMemory: -1) == .small)
    }

    @Test func slicesWithANonZeroStartIndexParse() {
        var parser = HTTP1MessageParser(role: .request, limits: .standard)
        let events = parser.feed(offsetSlice(bytes("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhel"))) + parser.feed(offsetSlice(bytes("lo")))
        #expect(completed(events).first?.body == bytes("hello"))
    }

    /// A rescan of the whole buffer per byte would need billions of steps here.
    @Test(.timeLimit(.minutes(1))) func oneByteAtATimeIsLinear() {
        var parser = HTTP1MessageParser(role: .response, limits: .standard)
        let head = "HTTP/1.1 200 OK\r\nX-Fold: a\r\n" + String(repeating: " b\r\n", count: 5_000) + "X: "
            + String(repeating: "a", count: 40_000) + "\r\nTransfer-Encoding: chunked\r\n\r\n"
        let chunks = String(repeating: "1\r\na\r\n", count: 50_000) + "0\r\n\r\n"
        var done: [HTTPMessageRecord] = []
        for byte in bytes(head + chunks) { done += completed(parser.feed(Data([byte]))) }
        #expect(done.first?.bodyLength == 50_000)
        #expect(parser.bufferedBytes == 0)
    }

    @Test func randomSplitsGiveTheSameMessages() {
        let stream = bytes("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world"
            + "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\nT: 1\r\n\r\nHTTP/1.1 304 Not Modified\r\n\r\n")
        var whole = HTTP1MessageParser(role: .response, limits: .standard)
        let expected = completed(whole.feed(stream))
        #expect(expected.count == 4)
        var generator = SeededGenerator(seed: 1)
        for _ in 0..<500 {
            var parser = HTTP1MessageParser(role: .response, limits: .standard)
            var rest = stream
            var messages: [HTTPMessageRecord] = []
            while !rest.isEmpty {
                let count = Int.random(in: 1...min(40, rest.count), using: &generator)
                messages += completed(parser.feed(rest.prefix(count)))
                rest = rest.dropFirst(count)
            }
            #expect(messages == expected)
        }
    }

    /// Random pieces of real syntax reach deeper states than pure noise; nothing may trap or outgrow the limits.
    @Test func randomBytesNeverTrapOrGrowWithoutBound() {
        let pieces = ["GET / HTTP/1.1\r\n", "HTTP/1.1 200 OK\r\n", "HTTP/1.1 101 X\r\n", "Content-Length: ", "Transfer-Encoding: chunked\r\n",
                      "\r\n", "\n", "\r", "0", "5", "ffffffffffffffff", "9223372036854775807", ":", ";", ",", " ", "-", "A: b\r\n"].map { bytes($0) }
        let limits = ExchangeLimits(maxHead: 2_048, maxRequestBody: 512, maxResponseBody: 512, inFlightBudget: 8_192)
        var generator = SeededGenerator(seed: 2)
        for round in 0..<3_000 {
            var parser = HTTP1MessageParser(role: round % 2 == 0 ? .request : .response, limits: limits)
            for _ in 0..<40 {
                var data = pieces.randomElement(using: &generator) ?? Data()
                if Int.random(in: 0..<8, using: &generator) == 0 {
                    data = Data((0..<Int.random(in: 0...64, using: &generator)).map { _ in UInt8.random(in: 0...255, using: &generator) })
                }
                _ = parser.feed(offsetSlice(data), requestMethod: Bool.random(using: &generator) ? "HEAD" : nil)
                #expect(parser.bufferedBytes < 80_000)
            }
            _ = parser.finish(closedCleanly: true)
            #expect(parser.bufferedBytes == 0)
        }
    }
}
