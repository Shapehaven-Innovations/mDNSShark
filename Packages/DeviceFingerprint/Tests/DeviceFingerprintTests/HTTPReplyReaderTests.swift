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
}
