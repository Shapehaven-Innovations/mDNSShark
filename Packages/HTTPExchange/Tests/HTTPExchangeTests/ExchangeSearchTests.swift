import Foundation
import Testing
@testable import HTTPExchange

@Suite struct ExchangeSearchTests {
    private func matches(_ text: String, _ record: HTTPExchangeRecord, body: String? = nil) -> Bool {
        ExchangeSearch.matches(SearchQuery(text), record: record, indexText: ExchangeSearch.indexText(for: record, bodyText: body))
    }

    private let record = exchange(request: requestMessage("POST", "/v1/Users", headers: [("Authorization", "Bearer ABC")]),
                                  response: responseMessage(200, headers: [("Server", "nginx")]))

    @Test func queryParsing() {
        #expect(SearchQuery("  Host:API  foo\tX:y status: ").terms == [
            .init(field: .host, text: "api"), .init(field: nil, text: "foo"), .init(field: nil, text: "x:y")
        ])
        #expect(SearchQuery("https://a:443").terms == [.init(field: nil, text: "https://a:443")])
    }

    @Test func emptyQueryMatchesEverything() { #expect(matches("  ", record)) }

    @Test func termsAreANDed() {
        #expect(matches("post users", record))
        #expect(matches("post missing", record) == false)
    }

    @Test func fieldPrefixRestrictsToField() {
        #expect(matches("401", record, body: "code 401"))
        #expect(matches("status:401", record, body: "code 401") == false)
        #expect(matches("status:200", record))
        #expect(matches("status:2", record))
        #expect(matches("status:0", record) == false)
        #expect(matches("method:post host:example port:443", record))
        #expect(matches("host:users", record) == false)
        #expect(matches("header:nginx", record))
        #expect(matches("header:users", record) == false)
    }

    @Test func portsAndWholeAddressesMatchExactly() {
        #expect(matches("port:44", record) == false)
        func host(_ term: String, _ host: String) -> Bool { SearchQuery("host:" + term).terms[0].matchesHost(host) }
        #expect(host("10.0.0.1", "10.0.0.1") && !host("10.0.0.1", "10.0.0.12") && host("10.0.0", "10.0.0.12"))
        #expect(host("fe80::1", "FE80::1%en0") && !host("fe80::1", "fe80::12") && host("bank", "www.bank.com"))
    }

    @Test func headerNamesAndValuesMatch() {
        #expect(matches("authorization", record))
        #expect(matches("bearer abc", record))
        #expect(ExchangeSearch.indexText(for: record, bodyText: nil).contains("authorization: bearer abc"))
    }

    @Test func bodyTextOnlyWhenProvided() {
        #expect(matches("needle", record, body: "a Needle"))
        #expect(matches("needle", record) == false)
    }

    @Test func hugeBodyTextIsCutOnACharacterBoundary() {
        let text = ExchangeSearch.indexText(for: record, bodyText: "a" + String(repeating: "\u{E9}", count: 100_000))
        #expect(text.utf8.count < 2 * ExchangeSearch.bodyIndexLimit + 200)
        #expect(text.contains("\u{FFFD}") == false)
    }

    @Test func indexTextIsLowercased() {
        let text = ExchangeSearch.indexText(for: record, bodyText: "BODY")
        #expect(text == text.lowercased())
        #expect(text.contains("/v1/users"))
    }

    @Test func statusFailedMatchesFailureRecords() {
        let failed = exchange(request: nil, response: nil, closeReason: .failed("OSStatus -9807"))
        let pending = exchange(response: nil)
        #expect(matches("status:failed", failed))
        #expect(matches("status:pending", failed) == false)
        #expect(matches("status:pending", pending))
        #expect(matches("status:failed", pending) == false)
        #expect(matches("status:pending", record) == false)
        #expect(matches("status:failed", record) == false)
    }
}
