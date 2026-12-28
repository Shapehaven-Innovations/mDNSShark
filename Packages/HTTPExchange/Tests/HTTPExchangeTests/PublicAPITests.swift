import Foundation
import HTTPExchange
import Testing

/// No @testable import: later stages can only use what compiles here.
@Suite struct PublicAPITests {
    @Test func publicParserFramesTwoPipelinedRequests() {
        var parser = HTTP1MessageParser(role: .request, limits: .standard)
        let events = parser.feed(Data("POST /a HTTP/1.1\r\nContent-Length: 2\r\n\r\nhiGET /b HTTP/1.1\r\n\r\n".utf8))
        var targets: [String?] = []
        for case .complete(let message) in events { targets.append(message.target) }
        #expect(targets == ["/a", "/b"])
        #expect(parser.finish(closedCleanly: true) == nil)
    }
}
