import Foundation
import Testing
@testable import HTTPExchange

@Suite struct ExchangeLineCodingTests {
    @Test func roundTripKeepsHeaderOrderAndBinaryBody() throws {
        let original = exchange(request: requestMessage("POST", headers: [("b", "1"), ("a", "2"), ("a", "3")],
                                                        body: Data([0, 255, 10])))
        let line = try ExchangeLineCoding.encode(original)
        #expect(line.last == 10)
        #expect(line.dropLast().contains(10) == false)
        let decoded = ExchangeLineCoding.decode(line)
        #expect(decoded.records == [original])
        #expect(decoded.consumed == line.count)
    }

    @Test func everyOptionalFieldRoundTrips() throws {
        for reason in [CloseReason.deviceClosed, .upstreamEnded, .tunnelStopped, .capExceeded, .failed("OSStatus -9807\nline")] {
            var record = exchange(closeReason: reason)
            record.interimStatuses = [100, 103]
            record.protocolNote = .websocketUpgrade
            record.timing = ExchangeTiming(requestHeadAt: fixtureStart, requestEndAt: fixtureStart.addingTimeInterval(1),
                                           responseHeadAt: nil, responseEndAt: nil)
            #expect(ExchangeLineCoding.decode(try ExchangeLineCoding.encode(record)).records == [record])
        }
    }

    @Test func datesAreISO8601WithMilliseconds() throws {
        let text = String(bytes: try ExchangeLineCoding.encode(exchange()), encoding: .utf8) ?? ""
        #expect(text.contains("\"2023-11-14T22:13:20.123Z\""))
        for millisecond in 0..<1000 {
            let date = Date(timeIntervalSince1970: 1_700_000_000 + Double(millisecond) / 1000)
            #expect(ExchangeDate.date(from: ExchangeDate.string(from: date)) == date)
        }
    }

    @Test func partialLastLineIsNotConsumed() throws {
        let two = try ExchangeLineCoding.encode(exchange()) + ExchangeLineCoding.encode(exchange())
        let third = try ExchangeLineCoding.encode(exchange())
        let decoded = ExchangeLineCoding.decode(two + third.prefix(third.count / 2))
        #expect(decoded.records.count == 2)
        #expect(decoded.consumed == two.count)
    }

    @Test func badLineIsSkipped() throws {
        let line = try ExchangeLineCoding.encode(exchange())
        let data = line + bytes("{not json}\n\n") + line
        let decoded = ExchangeLineCoding.decode(data)
        #expect(decoded.records.count == 2)
        #expect(decoded.consumed == data.count)
    }

    @Test func higherSchemaVersionIsSkipped() throws {
        var future = exchange()
        future.schemaVersion = 99
        let line = try ExchangeLineCoding.encode(exchange())
        #expect(ExchangeLineCoding.decode(try line + ExchangeLineCoding.encode(future) + line).records.count == 2)
    }

    @Test func unknownOptionalFieldsAndNotesAreTolerated() throws {
        var record = exchange()
        record.protocolNote = .notHTTP1
        let text = String(bytes: try ExchangeLineCoding.encode(record), encoding: .utf8) ?? ""
        let changed = text.replacingOccurrences(of: "\"notHTTP1\"", with: "\"laterNote\",\"replayOf\":\"x\"")
        #expect(changed != text)
        let decoded = ExchangeLineCoding.decode(bytes(changed)).records
        #expect(decoded.count == 1)
        #expect(decoded.first?.protocolNote == nil)
    }

    @Test func decodesASliceWithANonZeroStartIndex() throws {
        let line = try ExchangeLineCoding.encode(exchange())
        let decoded = ExchangeLineCoding.decode(offsetSlice(line + line + bytes("{")))
        #expect(decoded.records.count == 2)
        #expect(decoded.consumed == line.count * 2)
        #expect(ExchangeLineCoding.decode(Data()).consumed == 0)
    }
}
