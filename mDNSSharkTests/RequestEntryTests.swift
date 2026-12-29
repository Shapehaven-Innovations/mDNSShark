import DeviceFingerprint
import Foundation
import HTTPExchange
import Testing
@testable import mDNSShark

@Suite("Requests from a device port or a capture")
struct RequestEntryTests {
    private func device(_ ip: String = "192.168.1.20", maker: String? = nil, ports: [Int] = [80]) -> DiscoveredDevice {
        DiscoveredDevice(hostname: "nas.local", ipAddress: ip, manufacturer: maker, openPorts: ports, addresses: [ip])
    }

    private func row(_ port: Int?, types: [String] = [], open: Bool = true, transport: String = "tcp") -> PortsAndServices.Row {
        PortsAndServices.Row(port: port, transport: transport, serviceTypes: types, isOpen: open)
    }

    private func url(_ row: PortsAndServices.Row, _ device: DiscoveredDevice) -> String? { DevicePortRequest.draft(for: row, device: device)?.url }

    @Test func openWebPortsGiveAnAddress() {
        #expect(url(row(80), device()) == "http://192.168.1.20/")
        #expect(url(row(8443), device()) == "https://192.168.1.20:8443/")
        #expect(url(row(443), device()) == "https://192.168.1.20/")
        #expect(url(row(9443, types: ["_https._tcp."]), device()) == "https://192.168.1.20:9443/")
        #expect(url(row(631, types: ["_ipp._tcp", "_http._tcp"]), device()) == "http://192.168.1.20:631/")
        #expect(url(row(80), device("fd00::5")) == "http://[fd00::5]/")
        #expect(DevicePortRequest.draft(for: row(80), device: device())?.origin == .device(ip: "192.168.1.20", port: 80))
    }

    @Test func whatTheProbesSawCounts() {
        var seen = device()
        seen.httpRedirectByPort = [81: "https://x/"]
        #expect(url(row(81), seen) == "http://192.168.1.20:81/")
        seen.certificatesByPort = [9999: TLSCertificateSummary(sha256: "aa", isSelfSigned: true)]
        #expect(url(row(9999), seen) == "https://192.168.1.20:9999/")
    }

    @Test func otherRowsGiveNothing() throws {
        #expect(url(row(22), device()) == nil)
        #expect(url(row(80, types: ["_http._tcp"], open: false), device()) == nil)
        #expect(url(row(nil, types: ["_http._tcp"]), device()) == nil)
        #expect(url(row(80, transport: "udp"), device()) == nil)
        #expect(url(row(80), device("203.0.113.5")) == nil)
        #expect(url(row(80), device("Unknown")) == nil)
        #expect(url(row(80), device("fe80::1%en0")) == nil)
        #expect(url(row(80), device(maker: PaymentTerminalHint.vendorNames.first)) == nil)
        var refused = device()
        refused.probeRefused = true
        #expect(url(row(80), refused) == nil)
    }

    // MARK: Captured requests

    private func record(_ target: String = "/login?x=1", headers: [(String, String)] = [], body: Data? = nil, length: Int? = nil, cut: Bool = false) -> HTTPExchangeRecord {
        let request = HTTPMessageRecord(startLine: .request(method: "POST", target: target, version: "HTTP/1.1"),
                                        headers: headers.map { HTTPHeaderField(name: $0.0, value: $0.1) },
                                        body: body, bodyLength: length ?? body?.count ?? 0, bodyTruncated: cut, complete: true)
        return HTTPExchangeRecord(sessionNumber: 1, indexInSession: 0, host: "h.example", destinationIP: "203.0.113.5", destinationPort: 443,
                                  upstreamVerified: true, startedAt: Date(), request: request)
    }

    @Test func aCapturedRequestIsCopiedAsItWas() throws {
        let record = record(headers: [("Host", "h.example"), ("Authorization", "Bearer a"), ("X-A", "1"), ("X-A", "2")], body: Data("é=1\r\n".utf8))
        let (draft, note) = try #require(RequestDraft.captured(record))
        #expect(draft.method == "POST")
        #expect(draft.url == "https://h.example/login?x=1")
        #expect(draft.headers.map(\.name) == ["Host", "Authorization", "X-A", "X-A"])
        #expect(draft.headers.map(\.value) == ["h.example", "Bearer a", "1", "2"])
        #expect(draft.headers.map(\.enabled) == [true, true, true, true])
        #expect(draft.body == "é=1\r\n")
        #expect(draft.origin == .capture(exchangeID: record.id))
        #expect(note == nil)
    }

    @Test func framingHeadersAreTurnedOff() throws {
        let draft = try #require(RequestDraft.captured(record(headers: [("accept-encoding", "gzip, zstd"), ("Transfer-Encoding", "chunked"), ("A", "1")]))).draft
        #expect(draft.headers.map(\.enabled) == [false, false, true])
    }

    @Test func aBodyThatIsNotWholeTextIsNamed() throws {
        let cases = [record(body: Data([0xFF, 0xD8, 0])), record(length: 2_300_000), record(body: Data("abc".utf8), length: 9, cut: true),
                     record(headers: [("Content-Encoding", "gzip")], body: Data("abc".utf8))]
        for record in cases {
            let (draft, note) = try #require(RequestDraft.captured(record))
            #expect(draft.body == nil)
            #expect(note != nil)
        }
        let empty = try #require(RequestDraft.captured(record()))
        #expect(empty.note == nil)
    }

    @Test func anUnfinishedRequestIsNamed() throws {
        var cut = record(headers: [("Content-Length", "500")])
        cut.request?.complete = false
        #expect(try #require(RequestDraft.captured(cut)).note?.contains("whole request") == true)
        cut.request?.body = Data("abc".utf8)
        cut.request?.bodyLength = 3
        let (draft, note) = try #require(RequestDraft.captured(cut))
        #expect(draft.body == nil)
        #expect(note?.contains("3 bytes") == false)
    }

    @Test func aLostBodyTakesItsEncodingAlong() throws {
        let lost = try #require(RequestDraft.captured(record(headers: [("Content-Encoding", "gzip")], body: Data([0x1F, 0x8B])))).draft
        #expect(lost.headers.map(\.enabled) == [false])
        let kept = try #require(RequestDraft.captured(record(headers: [("Content-Encoding", "identity")], body: Data("a".utf8)))).draft
        #expect(kept.headers.map(\.enabled) == [true])
    }

    @Test func withoutARequestThereIsNothingToEdit() {
        var empty = record()
        empty.request = nil
        #expect(RequestDraft.captured(empty) == nil)
    }
}
