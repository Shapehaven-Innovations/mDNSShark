import Foundation
import os
import Testing
@testable import HTTPExchange

private let meta = SessionMeta(host: "api.example.com", destinationIP: "203.0.113.5", destinationPort: 443, upstreamVerified: true)

private func assembler(_ limits: ExchangeLimits = .standard) -> ExchangeAssembler {
    ExchangeAssembler(sessionNumber: 12, meta: meta, limits: limits)
}

private func get(_ target: String) -> Data { bytes("GET \(target) HTTP/1.1\r\n\r\n") }
private func ok(_ body: String) -> Data { bytes("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)") }

@Suite struct ExchangeAssemblerTests {
    @Test func keepAliveSequencePairsInOrder() {
        let session = assembler()
        #expect(session.feedRequest(get("/a")).isEmpty)
        #expect(session.feedRequest(get("/b")).isEmpty)
        let records = session.feedResponse(ok("one") + ok("two"))
        #expect(records.map(\.indexInSession) == [0, 1])
        #expect(records.map { $0.request?.target } == ["/a", "/b"])
        #expect(records.map { $0.response?.body } == [bytes("one"), bytes("two")])
        #expect(records.allSatisfy { $0.sessionNumber == 12 && $0.host == "api.example.com" && $0.closeReason == nil })
        #expect(session.finish(reason: .deviceClosed).isEmpty)
    }

    @Test func cutSecondStartLineIsNotCalledNonHTTP() {
        let session = assembler()
        _ = session.feedRequest(get("/a") + bytes("GET /b"))
        #expect(session.feedResponse(ok("one")).count == 1)
        #expect(session.finish(reason: .deviceClosed).allSatisfy { $0.protocolNote == nil })
    }

    @Test func hundredContinueIsInterim() {
        let session = assembler()
        _ = session.feedRequest(bytes("POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n"))
        #expect(session.feedResponse(bytes("HTTP/1.1 100 Continue\r\n\r\n")).isEmpty)
        _ = session.feedRequest(bytes("hi"))
        let records = session.feedResponse(ok("x"))
        #expect(records.count == 1)
        #expect(records.first?.interimStatuses == [100])
        #expect(records.first?.response?.status == 200)
        #expect(records.first?.request?.body == bytes("hi"))
        #expect(records.first?.request?.complete == true)
    }

    @Test func interimFloodIsBounded() {
        let session = assembler()
        _ = session.feedRequest(get("/"))
        for _ in 0..<1_000 { _ = session.feedResponse(bytes("HTTP/1.1 103 X\r\n\r\n")) }
        #expect(session.feedResponse(ok("")).first?.interimStatuses.count == ExchangeAssembler.maxInterimStatuses)
    }

    @Test func headThenGetOnOneConnectionFramesEachResponseByItsOwnMethod() {
        let session = assembler()
        _ = session.feedRequest(bytes("HEAD /a HTTP/1.1\r\n\r\n") + get("/b"))
        // Both responses in one chunk, so the method has to change inside it.
        let records = session.feedResponse(bytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n") + ok("hello"))
        #expect(records.map { $0.response?.bodyLength } == [0, 5])
        #expect(records.map { $0.response?.complete } == [true, true])
    }

    @Test func closeMidBodyFlushesIncomplete() {
        let session = assembler()
        _ = session.feedRequest(get("/"))
        _ = session.feedResponse(bytes("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"))
        let records = session.finish(reason: .deviceClosed)
        #expect(records.count == 1)
        #expect(records.first?.response?.complete == false)
        #expect(records.first?.response?.body == bytes("abc"))
        #expect(records.first?.closeReason == .deviceClosed)
        #expect(session.finish(reason: .tunnelStopped).isEmpty)
    }

    @Test func unfinishedRequestIsFlushed() {
        for (text, target) in [("POST /p HTTP/1.1\r\nContent-Length: 5\r\n\r\nhe", "/p"), ("GET /cut HTTP/1.1\r\nA: 1\r\nB", "/cut")] {
            let session = assembler()
            _ = session.feedRequest(bytes(text))
            let records = session.finish(reason: .upstreamEnded)
            #expect(records.map { $0.request?.target } == [target])
            #expect(records.first?.request?.complete == false)
            #expect(records.first?.response == nil)
        }
    }

    @Test func closeDelimitedCompleteOnlyForUpstreamEnded() {
        for reason in [CloseReason.upstreamEnded, .deviceClosed, nil] {
            let session = assembler()
            _ = session.feedRequest(get("/"))
            _ = session.feedResponse(bytes("HTTP/1.1 200 OK\r\n\r\nbody"))
            let record = session.finish(reason: reason).first
            #expect(record?.response?.complete == (reason == .upstreamEnded))
            #expect((record?.timing.responseEndAt != nil) == (reason == .upstreamEnded))
            #expect(record?.closeReason == reason)
        }
    }

    @Test func gapMarksIncompleteAndStopsRecording() {
        let session = assembler()
        _ = session.feedRequest(get("/"))
        _ = session.feedResponse(bytes("HTTP/1.1 200 OK\r\n\r\nabc"))
        session.markGap(direction: .response, bytes: 100)
        #expect(session.bufferedBytes >= 3)
        let records = session.feedResponse(bytes("more")) + session.feedRequest(get("/later")) + session.finish(reason: .upstreamEnded)
        #expect(records.count == 1)
        #expect(records.first?.response?.complete == false)
        #expect(records.first?.closeReason == .capExceeded)
        #expect(session.finish(reason: nil).isEmpty)
    }

    @Test func gapBeforeAnyRequestStillLeavesARecord() {
        let session = assembler()
        session.markGap(direction: .request, bytes: 100)
        let records = session.finish(reason: .deviceClosed)
        #expect(records.count == 1)
        #expect(records.first?.request == nil)
        #expect(records.first?.closeReason == .capExceeded)
    }

    @Test func timingFieldsAreSet() {
        let ticks = OSAllocatedUnfairLock(initialState: 0.0)
        let session = ExchangeAssembler(sessionNumber: 1, meta: meta, limits: .standard) {
            ticks.withLock { $0 += 1; return Date(timeIntervalSince1970: $0) }
        }
        _ = session.feedRequest(bytes("POST / HTTP/1.1\r\n"))
        _ = session.feedRequest(bytes("Content-Length: 2\r\n\r\nh"))
        _ = session.feedRequest(bytes("i"))
        _ = session.feedResponse(bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh"))
        let record = session.feedResponse(bytes("i")).first
        #expect(record?.startedAt == Date(timeIntervalSince1970: 1))
        let timing = record?.timing
        #expect(timing == ExchangeTiming(requestHeadAt: Date(timeIntervalSince1970: 2), requestEndAt: Date(timeIntervalSince1970: 3),
                                         responseHeadAt: Date(timeIntervalSince1970: 4), responseEndAt: Date(timeIntervalSince1970: 5)))
    }

    @Test func notHTTPConnectionGivesOneRecord() {
        for text in ["\u{10}\u{0C}MQTT", "ABC"] {
            let session = assembler()
            var records = session.feedRequest(bytes(text)) + session.feedRequest(bytes("more")) + session.feedResponse(bytes("junk"))
            records += session.finish(reason: .deviceClosed)
            #expect(records.count == 1)
            #expect(records.first?.protocolNote == .notHTTP1)
            #expect(records.first?.request == nil)
            #expect(records.first?.closeReason == .deviceClosed)
        }
    }

    @Test func http2ConnectionGivesOneRecord() {
        let session = assembler()
        _ = session.feedRequest(bytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
        _ = session.feedResponse(Data([0, 0, 0, 4, 0, 0, 0, 0, 0]))
        #expect(session.finish(reason: nil).map(\.protocolNote) == [.http2Preface])
    }

    @Test func framingErrorKeepsTheMessagesReadSoFar() {
        let session = assembler()
        _ = session.feedRequest(get("/"))
        _ = session.feedResponse(bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nzz\r\n"))
        let record = session.finish(reason: .upstreamEnded).first
        #expect(record?.protocolNote == .framingError)
        #expect(record?.response?.body == bytes("abc"))
        #expect(record?.response?.complete == false)
    }

    @Test func oversizedRequestHeadKeepsItsStartLine() {
        let session = assembler()
        _ = session.feedRequest(bytes("GET /big HTTP/1.1\r\nA: " + String(repeating: "a", count: 70_000)))
        let record = session.finish(reason: nil).first
        #expect(record?.protocolNote == .headTooLarge)
        #expect(record?.request?.target == "/big")
    }

    @Test func websocketUpgradeIsNotedAndLaterBytesIgnored() {
        let session = assembler()
        _ = session.feedRequest(bytes("GET /ws HTTP/1.1\r\nUpgrade: WebSocket\r\n\r\n"))
        let records = session.feedResponse(bytes("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n") + Data([0x81, 0]))
        #expect(records.count == 1)
        #expect(records.first?.protocolNote == .websocketUpgrade)
        #expect(records.first?.response?.status == 101)
        #expect(session.feedRequest(Data([0x81, 0x80])).isEmpty)
        #expect(session.finish(reason: .deviceClosed).isEmpty)
    }

    @Test func responseWithoutARequestIsRecorded() {
        let session = assembler()
        let records = session.feedResponse(bytes("HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n"))
        #expect(records.count == 1)
        #expect(records.first?.request == nil)
        #expect(records.first?.protocolNote == .notHTTP1)
        #expect(records.first?.response?.status == 408)
    }

    @Test func earlyResponseEmitsOnceAndTheNextPairStillMatches() {
        let session = assembler()
        _ = session.feedRequest(bytes("POST /up HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc"))
        let early = session.feedResponse(bytes("HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n"))
        #expect(early.count == 1)
        #expect(early.first?.request?.body == bytes("abc"))
        #expect(early.first?.request?.complete == false)
        _ = session.feedRequest(bytes("defghij") + get("/next"))
        let next = session.feedResponse(ok("x"))
        #expect(next.map { $0.request?.target } == ["/next"])
        #expect(next.first?.indexInSession == 1)
        #expect(session.finish(reason: nil).isEmpty)
    }

    @Test func headsOnlyAppliesToMessagesThatStartWhileItIsOn() {
        let session = assembler()
        _ = session.feedRequest(get("/1") + get("/2") + get("/3"))
        _ = session.feedResponse(bytes("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab"))
        session.headsOnly = true
        let records = session.feedResponse(bytes("cd") + ok("skipped"))
        session.headsOnly = false
        let last = session.feedResponse(ok("back"))
        #expect(records.map { $0.response?.body } == [bytes("abcd"), nil])
        #expect(records.last?.response?.bodyLength == 7)
        #expect(records.last?.response?.complete == true)
        #expect(last.first?.response?.body == bytes("back"))
    }

    @Test func bufferedBytesFallsAfterEmit() {
        let session = assembler()
        #expect(session.bufferedBytes == 0)
        _ = session.feedRequest(bytes("POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\n" + String(repeating: "a", count: 1_000)))
        #expect(session.bufferedBytes > 1_000)
        _ = session.feedResponse(bytes("HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n" + String(repeating: "b", count: 400)))
        #expect(session.bufferedBytes > 1_400)
        #expect(session.feedResponse(bytes(String(repeating: "b", count: 100))).count == 1)
        #expect(session.bufferedBytes == 0)
    }

    @Test func endlessPipeliningStopsAtTheCaps() {
        let small = assembler()
        for _ in 0..<5_000 { _ = small.feedRequest(get("/")) }
        let queued = small.finish(reason: .deviceClosed)
        #expect(queued.count == ExchangeAssembler.maxOpenExchanges)
        #expect(queued.allSatisfy { $0.closeReason == .capExceeded })

        let large = assembler(.small)
        let post = bytes("POST / HTTP/1.1\r\nContent-Length: 60000\r\n\r\n" + String(repeating: "a", count: 60_000))
        for _ in 0..<100 {
            _ = large.feedRequest(post)
            #expect(large.bufferedBytes < ExchangeLimits.small.inFlightBudget + 70_000)
        }
        #expect(large.bufferedBytes > ExchangeLimits.small.inFlightBudget)
        #expect(large.finish(reason: nil).last?.closeReason == .capExceeded)
        #expect(large.bufferedBytes == 0)
    }

    @Test func randomSplitsGiveTheSameExchanges() {
        let requests = get("/a") + bytes("HEAD /h HTTP/1.1\r\n\r\nPOST /p HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody")
        let responses = ok("one") + bytes("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n"
            + "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n")
        var generator = SeededGenerator(seed: 3)
        for _ in 0..<300 {
            let session = assembler()
            var records: [HTTPExchangeRecord] = []
            for (stream, feed) in [(requests, session.feedRequest), (responses, session.feedResponse)] {
                var rest = stream
                while !rest.isEmpty {
                    let count = Int.random(in: 1...min(30, rest.count), using: &generator)
                    records += feed(offsetSlice(rest.prefix(count)))
                    rest = rest.dropFirst(count)
                }
            }
            #expect(records.map { $0.request?.target } == ["/a", "/h", "/p"])
            #expect(records.map { $0.response?.bodyLength } == [3, 0, 2])
            #expect(records.last?.interimStatuses == [100])
            #expect(session.finish(reason: nil).isEmpty)
        }
    }

    @Test func randomTrafficNeverTraps() {
        let pieces = ["GET / HTTP/1.1\r\n\r\n", "POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\n", "abc", "HTTP/1.1 200 OK\r\n\r\n",
                      "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", "HTTP/1.1 100 X\r\n\r\n", "HTTP/1.1 101 X\r\n\r\n", "\r\n", "\u{0}"].map { bytes($0) }
        var generator = SeededGenerator(seed: 4)
        for _ in 0..<3_000 {
            let session = assembler(.small)
            var ids: [UUID] = []
            for _ in 0..<20 {
                let piece = pieces.randomElement(using: &generator) ?? Data()
                switch Int.random(in: 0..<20, using: &generator) {
                case 0: session.markGap(direction: .request, bytes: 1)
                case 1...9: ids += session.feedRequest(piece).map(\.id)
                default: ids += session.feedResponse(piece).map(\.id)
                }
            }
            ids += session.finish(reason: .upstreamEnded).map(\.id)
            #expect(Set(ids).count == ids.count)
            #expect(session.bufferedBytes == 0)
        }
    }
}
