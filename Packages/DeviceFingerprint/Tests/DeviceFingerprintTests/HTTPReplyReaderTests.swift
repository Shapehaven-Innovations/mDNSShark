import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("A web answer is read to its end")
struct HTTPReplyReaderTests {
    private func head(_ headers: String..., status: String = "200 OK") -> String { (["HTTP/1.1 \(status)"] + headers).joined(separator: "\r\n") + "\r\n\r\n" }
    /// The need after each chunk.
    private func needs(_ chunks: [String]) -> [HTTPReplyReader.Need] {
        var reader = HTTPReplyReader()
        return chunks.map { reader.add(Data($0.utf8), isComplete: false) }
    }

    @Test func headersAloneAreNotTheEndOfAPage() {
        let title = "<title>Acme NVR</title>"
        #expect(needs([head("Content-Type: text/html"), title]) == [.more, .moreOrQuiet])
        #expect(needs([head("Content-Type: text/html", "Content-Length: 900"), title]) == [.more, .more])
        #expect(needs([head("Content-Type: text/html", "Transfer-Encoding: chunked"), "17\r\n\(title)\r\n"]) == [.more, .more])
        #expect(needs([head("Content-Type: text/html"), "<html><head></head>"]) == [.more, .moreOrQuiet])
        #expect(needs(["HTTP/1.1 200 OK\r\nServer: a\r\n"]) == [.more])
    }

    @Test func aFinishedReplyIsDone() {
        #expect(needs([head("Content-Length: 5") + "hello"]) == [.done])
        #expect(needs([head("Content-Type: application/json", "Content-Length: 12"), "{\"fw\":\"2.1\"}"]) == [.more, .done])
        #expect(needs([head("Content-Length: 0", status: "401 Unauthorized")]) == [.done])
        #expect(needs([head(status: "401 Unauthorized")]) == [.moreOrQuiet])
        #expect(needs([head(status: "304 Not Modified")]) == [.done] && needs([head(status: "204 No Content")]) == [.done])
        #expect(needs([head("Transfer-Encoding: chunked"), "5\r\nhello\r\n", "0\r\n\r\n"]) == [.more, .more, .done])
        #expect(needs([head("Transfer-Encoding: chunked"), "0\r\nX-Sum: 1\r\n", "\r\n"]) == [.more, .more, .done])
        // Bytes that are no HTTP have no headers to wait for.
        #expect(needs(["\u{1}\u{2}"]) == [.moreOrQuiet])
    }

    @Test func aLongReplyIsCutAndSaysSo() {
        var reader = HTTPReplyReader()
        #expect(reader.add(Data(repeating: 0x61, count: 70_000), isComplete: false) == .done)
        #expect(reader.data.count == 65_536 && reader.incomplete == "Cut at 64 KB")
        var known = HTTPReplyReader()
        #expect(known.add(Data((head("Content-Length: 122880") + String(repeating: "a", count: 70_000)).utf8), isComplete: false) == .done)
        #expect(known.expectedBytes == 122_880 && known.incomplete == "Cut at 64 KB of 120 KB")
    }

    @Test func theEndSaysWhyAReplyIsIncomplete() {
        func text(_ chunk: String, _ end: HTTPReplyReader.End) -> String? {
            var reader = HTTPReplyReader()
            _ = reader.add(Data(chunk.utf8), isComplete: false)
            reader.stop(end)
            return reader.incomplete
        }
        let part = head("Content-Length: 900") + String(repeating: "a", count: 500)
        #expect(text(head(), .quiet) == "Ended after 0.5 s of silence" && text(head(), .complete) == nil)
        #expect(text(part, .timedOut) == "Ended at the timeout, 500 of 900 bytes" && text(head(), .timedOut) == "Ended at the timeout")
        #expect(text("", .timedOut) == nil)
        var closed = HTTPReplyReader()
        #expect(closed.add(Data(part.utf8), isComplete: true) == .done && closed.incomplete == "Closed early, 500 of 900 bytes")
        // Without a length, closing is how the server says it is done.
        var whole = HTTPReplyReader()
        #expect(whole.add(Data((head() + "x").utf8), isComplete: true) == .done && whole.incomplete == nil)
    }

    @Test func hostileFramingNeverCrashes() {
        for value in ["-5", "99999999999999999999999", "x", ""] { #expect(needs([head("Content-Length: \(value)") + "a"]) == [.moreOrQuiet]) }
        #expect(needs([head("Transfer-Encoding: chunked") + "FFFFFFFFFFFFFFFF\r\na"]) == [.more])
        #expect(needs([head("Transfer-Encoding: chunked") + "zz\r\na"]) == [.moreOrQuiet])
        #expect(needs([head("Content-Length: \(Int.max)") + "a"]) == [.more])
    }

    /// What reading `reply` in pieces of `size` bytes gives: the need after the last byte, the text for a timeout there, and the bytes looked at.
    private func read(_ reply: Data, by size: Int) -> (need: HTTPReplyReader.Need, incomplete: String?, expected: Int?, data: Data, examined: Int) {
        var reader = HTTPReplyReader(), need = HTTPReplyReader.Need.more, at = 0
        while at < reply.count, need != .done {
            need = reader.add(reply[at..<min(at + size, reply.count)], isComplete: false)
            at += size
        }
        if need != .done { reader.stop(.timedOut) }
        return (need, reader.incomplete, reader.expectedBytes, reader.data, reader.examinedBytes)
    }

    @Test func everyByteIsLookedAtOnce() {
        let page = String(repeating: "<p>a</p>", count: 7_000)
        let chunks = String(repeating: "10\r\n0123456789abcdef\r\n", count: 2_500)
        let replies = [head("Content-Type: text/html") + page, head("Content-Type: text/html", "Transfer-Encoding: chunked") + chunks,
                       "HTTP/1.1 200 OK\r\n" + String(repeating: "X-A: b\r\n", count: 7_000), "HTTP/1.1 200 OK\r\nX-A: " + String(repeating: "\r", count: 60_000),
                       head("Content-Type: text/html", "Transfer-Encoding: chunked") + "10\r\n0123456789abcdef\r\nzz\r\n" + page]
        for reply in replies.map({ Data($0.utf8) }) {
            #expect(read(reply, by: 16).examined <= 3 * reply.count)
            #expect(read(reply, by: 1).examined <= 3 * reply.count)
        }
    }

    @Test func theSizeOfThePiecesChangesNothing() {
        let html = head("Content-Type: text/html"), chunked = head("Content-Type: text/html", "Transfer-Encoding: chunked")
        let replies = [
            html + "<html><TITLE>Acme</Title>", html + "<p>no marker", html + "<bod", html + "<html><BODY class=a>", head("Content-Type: text/html", "Content-Length: 40") + "<title>Acme</title>",
            chunked + "13\r\n<title>Acme</title>\r\n0\r\n\r\n", chunked + "13;x=y\n<title>Acme</title>\n0\nX-Sum: 1\n\n", chunked + "13\r\n<title>Ac", chunked + "zz\r\n<title>Acme</title>",
            chunked + "2\r\nab\r\nzz\r\n<body>", chunked + "5\r\nhello\r\n0\r\nX-Sum: 1\r\n", chunked + "FFFFFFFFFFFFFFFF\r\na", chunked + "\r\n\r\n", chunked + "5",
            "HTTP/1.1 200 OK\nServer: a\n\nbody", "HTTP/1.1 200 OK\r\nServer: a\n\r\n", "HTTP/1.1 204 No Content\r\n\r\n", "\n\nabc", "hello\r\n\r\nabc", "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n"
        ]
        for reply in replies.map({ Data($0.utf8) }) {
            let whole = read(reply, by: reply.count)
            for size in [1, 2, 3, 16] {
                let pieces = read(reply, by: size)
                // A reply that is done early leaves the bytes after its end unread.
                #expect(pieces.need == whole.need && pieces.incomplete == whole.incomplete && pieces.expected == whole.expected, "\(String(bytes: reply, encoding: .utf8) ?? "") by \(size)")
                #expect(reply.starts(with: pieces.data))
            }
        }
    }

    @Test func theLimitAndTheSplitReply() {
        var reader = HTTPReplyReader(maxBytes: 262_144)
        #expect(reader.add(Data((head("Content-Length: 300000") + String(repeating: "a", count: 300_000)).utf8), isComplete: false) == .done)
        #expect(reader.data.count == 262_144 && reader.incomplete == "Cut at 256 KB of 292 KB")
        var chunked = HTTPReplyReader()
        #expect(chunked.add(Data((head("Transfer-Encoding: chunked") + "5\r\nhello\r\n0\r\n\r\n").utf8), isComplete: false) == .done)
        #expect(chunked.reply.head.statusLine == "HTTP/1.1 200 OK" && chunked.reply.body == Data("hello".utf8))
        var bare = HTTPReplyReader()
        #expect(bare.add(Data("hello".utf8), isComplete: true) == .done && bare.reply.head.statusCode == nil && bare.reply.body == Data("hello".utf8))
    }

    @Test func anInterimReplyIsNotTheAnswer() {
        for size in [1, 7, 500] {
            let reply = read(Data((head(status: "100 Continue") + head("Content-Length: 5") + "hello").utf8), by: size)
            #expect(reply.need == .done && reply.expected == 5 && reply.incomplete == nil)
        }
        var reader = HTTPReplyReader()
        #expect(reader.add(Data((head(status: "100 Continue") + head("Content-Length: 5") + "hello").utf8), isComplete: false) == .done)
        #expect(reader.reply.head.statusCode == 200 && reader.reply.body == Data("hello".utf8))
    }

    @Test func anRTSPReplyEndsWithItsHeadersOrItsLength() {
        let head = "RTSP/1.0 200 OK\r\nCSeq: 1\r\n"
        #expect(needs([head]) == [.more])
        #expect(needs([head, "Public: OPTIONS\r\n\r\n"]) == [.more, .done])
        #expect(needs([head + "Content-Length: 5\r\n\r\nhe", "llo"]) == [.more, .done])
        #expect(needs(["RT", "SP/1.0 200 OK\r\n\r\n"]) == [.more, .done])
        var reader = HTTPReplyReader()
        #expect(reader.add(Data((head + "Content-Length: 9\r\n\r\nhe").utf8), isComplete: true) == .done && reader.incomplete == "Closed early, 2 of 9 bytes")
        var unfinished = HTTPReplyReader()
        #expect(unfinished.add(Data(head.utf8), isComplete: true) == .done && unfinished.incomplete == "Closed early")
    }
}
