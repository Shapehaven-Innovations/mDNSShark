// mDNSSharkTests/SSDPReplyTests.swift
import Testing
import Foundation
import Network
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("Every SSDP reply is kept at its sender and every description is fetched once")
struct SSDPReplyTests {
    private final class Log {
        var fetches: [String] = []
        /// Descriptions handed to the probe set, which fetches them itself.
        var probed: [URL] = []
    }
    private let a = "192.0.2.40", b = "192.0.2.41"

    private func viewModel(_ log: Log = Log(), arp: (@Sendable (String) -> ARPLookup)? = nil) -> NetworkScanViewModel {
        let own = LocalInterfaces.OwnAddresses(primary: ["10.10.30.5"], all: ["10.10.30.5"],
                                               ipv4Subnets: [.init(network: LocalInterfaces.ipv4Value("10.10.30.0")!, prefixLength: 24), .init(network: LocalInterfaces.ipv4Value("192.0.2.0")!, prefixLength: 24)],
                                               gatewaysIPv4: ["10.10.30.1"], primarySubnet: .init(network: LocalInterfaces.ipv4Value("10.10.30.0")!, prefixLength: 24))
        return NetworkScanViewModel(ownAddresses: { own }, probe: { if let url = $1 { log.probed.append(url) } }, descriptionFetch: { log.fetches.append("\($0) \($1.absoluteString)") }, googleWifi: { _ in },
                                    arpLookup: arp, arpTrigger: { _ in }, arpGateTiming: .init(pollInterval: .milliseconds(10), maxWait: .milliseconds(30)))
    }

    private func reply(usn: String? = "uuid:1", location: String? = nil, server: String? = nil, st: String? = nil, more: String = "", first: String = "HTTP/1.1 200 OK") -> Data {
        let lines = [("USN", usn), ("LOCATION", location), ("SERVER", server), ("ST", st)].compactMap { name, value in value.map { "\(name): \($0)\r\n" } }
        return Data((first + "\r\n" + lines.joined() + more + "\r\n").utf8)
    }

    /// The rows a scanner makes of `replies`.
    private func rows(_ replies: [(sender: String, data: Data)], staleToken: Bool = false) async -> [NetworkScanner.Device] {
        let scanner = NetworkScanner()
        for reply in replies { scanner.receiveSSDP(.init(data: reply.data, sender: reply.sender, ttl: nil), token: scanner.scanToken - (staleToken ? 1 : 0)) }
        await withCheckedContinuation { done in DispatchQueue.main.async { done.resume() } }
        return scanner.devices
    }

    private func device(_ vm: NetworkScanViewModel, _ ip: String) throws -> DiscoveredDevice { try #require(vm.devices.first { $0.ipAddress == ip }) }
    private func values(_ device: DiscoveredDevice, _ label: String) -> [String] { device.facts.filter { $0.label == label }.map(\.value) }

    private func answered(_ vm: NetworkScanViewModel) -> [String: Bool] {
        vm.seedScanStart(Date())
        return Dictionary((vm.lanScanInput()?.observations ?? []).map { ($0.ip ?? "", $0.answered) }, uniquingKeysWith: { first, _ in first })
    }

    @Test func aDescriptionOnAnotherAddressStaysThere() async throws {
        let log = Log(), vm = viewModel(log), url = try #require(URL(string: "http://\(a)/desc.xml"))
        vm.apply(raw: await rows([(b, reply(location: url.absoluteString, server: "Acme/1"))]))
        #expect(log.fetches == ["\(a) \(url.absoluteString)"])
        #expect(vm.devices.map(\.ipAddress) == [a, b])
        vm.ingestEnrichment(ip: a, enrichments: [], completesProbeSet: false, unanswered: url)
        let silent = try device(vm, a), sender = try device(vm, b)
        #expect(silent.facts.map { "\($0.group.origin ?? "-") \($0.label): \($0.value)" } == ["port 80 /desc.xml Incomplete: Named in a reply from \(b), did not answer"])
        #expect(!silent.heardSSDP && silent.openPorts.isEmpty && silent.ssdpServer == nil && !silent.networkNote(ownCIDRs: []).contains("SSDP reply"))
        #expect(sender.heardSSDP && sender.openPorts.isEmpty && sender.ssdpServer == "Acme/1" && sender.ssdpLocations == [url.absoluteString])
        #expect(values(sender, "LOCATION") == [url.absoluteString] && values(sender, "Status") == ["HTTP/1.1 200 OK"])
        #expect(answered(vm) == [a: false, b: true])
        vm.ingestEnrichment(ip: a, enrichments: [DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [80], source: .ssdpDescription)], completesProbeSet: false, upnpName: "Hall Lamp")
        #expect(try device(vm, a).hostname == "Hall Lamp" && device(vm, a).openPorts == [80])
        #expect(try device(vm, b).hostname == b && device(vm, b).openPorts.isEmpty)
        #expect(answered(vm) == [a: true, b: true])
    }

    @Test func aReplyWithoutALocationIsARow() async throws {
        let vm = viewModel()
        vm.apply(raw: await rows([(b, reply(usn: nil, server: "Acme/1")), (a, Data([1, 2])), (a, reply(first: "NOTIFY * HTTP/1.1"))]))
        let sender = try device(vm, b), odd = try device(vm, a)
        #expect(sender.heardSSDP && sender.ssdpServer == "Acme/1" && sender.networkNote(ownCIDRs: []).contains("SSDP reply"))
        #expect(values(odd, "Reply not decoded") == ["UDP 1900 from \(a): 01 02"] && values(odd, "Status") == ["NOTIFY * HTTP/1.1"])
        #expect(await rows([(b, reply())], staleToken: true).isEmpty)
    }

    @Test func everyHeaderIsAFact() async throws {
        let long = "http://\(b)/" + String(repeating: "a", count: 1_500), vm = viewModel()
        var data = reply(usn: nil, location: long, st: "upnp:rootdevice", more: "USN: uuid:9\r\nEXT:\r\nhue-bridgeid: 02005EFFFE005301\r\nName: x\r\nX-Place: Caf")
        data = data.dropLast(2) + Data([0xE9]) + Data("\r\n\r\n".utf8)
        vm.apply(raw: await rows([(b, data)]))
        let device = try device(vm, b)
        #expect(values(device, "USN") == ["uuid:9"] && values(device, "EXT") == ["(empty)"] && values(device, "hue-bridgeid") == ["02005EFFFE005301"] && values(device, "X-Place") == ["Café"])
        #expect(device.facts.first { $0.label == "Name" }.map { $0.isDeviceLabel && $0.part == .header } == true && device.facts.allSatisfy { $0.port == nil })
        #expect(device.recognitionEvidence.values[.searchTarget] == ["upnp:rootdevice", "uuid:9"] && device.recognitionEvidence.values[.productName] == nil)
        #expect(device.ssdpLocations.isEmpty)
    }

    @Test func repliesThatDifferAreAllKept() async throws {
        let log = Log(), vm = viewModel(log), one = "http://\(b):49152/a.xml", two = "http://\(b):49152/b.xml"
        vm.apply(raw: await rows([(b, reply(location: one, server: "Linux/4.4 UPnP/1.0", more: "DATE: 1\r\n")), (b, reply(location: two, server: "Acme TV/2.0", more: "DATE: 1\r\n")),
                                  (b, reply(location: one, server: "Linux/4.4 UPnP/1.0", more: "DATE: 2\r\nX-New: y\r\n")), (b, reply(location: two, server: "Acme TV/2.0", more: "DATE: 2\r\n"))]))
        let device = try device(vm, b)
        #expect(device.ssdpServers == ["Acme TV/2.0", "Linux/4.4 UPnP/1.0"] && device.ssdpServer == "Acme TV/2.0")
        #expect(device.recognitionEvidence.values[.serverHeader] == device.ssdpServers)
        #expect(values(device, "LOCATION") == [one, two] && values(device, "DATE") == ["2"] && values(device, "X-New") == ["y"])
        #expect(log.fetches == ["\(b) \(one)", "\(b) \(two)"])
    }

    @Test func repliesPastTheLimitAreCounted() async throws {
        let vm = viewModel()
        func many(_ count: Int) -> [(sender: String, data: Data)] { (0..<count).map { (b, reply(usn: "uuid:\($0)", st: "urn:\($0)")) } }
        vm.apply(raw: await rows(many(32)))
        #expect(try values(device(vm, b), "USN").count == 32 && values(device(vm, b), "ST").count == 32 && values(device(vm, b), DeviceFact.incomplete).isEmpty)
        vm.apply(raw: await rows(many(40) + [(a, reply())]))
        #expect(try values(device(vm, b), "USN").count == 32 && values(device(vm, b), DeviceFact.incomplete) == ["32 SSDP replies kept, 8 more"] && device(vm, a).heardSSDP)
        // One reply that repeats with ever new values ends as well.
        let growing = (0..<400).map { (sender: b, data: reply(more: "X-Count: \($0)\r\n")) }
        let kept = await rows(growing)
        #expect(kept.count == 1 && kept[0].ssdpHead?.lines.count ?? .max < 200 && kept[0].ssdpNotKept > 200)
    }

    @Test func descriptionsAreFetchedOnceAndLimited() async throws {
        let log = Log(), vm = viewModel(log), shared = "http://192.0.2.50/d.xml"
        let ten = (0..<10).map { (sender: b, data: reply(usn: "uuid:\($0)", location: "http://\(b)/\($0).xml")) }
        let raw = await rows(ten + [(a, reply(location: shared)), ("192.0.2.42", reply(location: shared))])
        vm.apply(raw: raw)
        vm.apply(raw: raw)
        #expect(log.fetches.filter { $0.hasPrefix(b) }.count == 8 && log.fetches.filter { $0.hasSuffix(shared) } == ["192.0.2.50 \(shared)"])
        #expect(try values(device(vm, b), DeviceFact.incomplete) == ["Stopped after 8 descriptions, 2 more"])
    }

    @Test func oneTargetIsAskedEightTimesWhoeverNamesIt() async throws {
        let log = Log(), vm = viewModel(log)
        vm.apply(raw: await rows((0..<160).map { ("192.0.2.\(100 + $0 / 8)", reply(usn: "uuid:\($0)", location: "http://\(a)/\($0).xml")) }))
        #expect(log.fetches.count == 8 && Set(log.fetches).count == 8)
        #expect(try values(device(vm, a), DeviceFact.incomplete) == ["Stopped after 8 descriptions, 152 more"] && values(device(vm, "192.0.2.119"), DeviceFact.incomplete).isEmpty)
        // One IPv6 address has many spellings.
        let v6 = Log(), other = viewModel(v6)
        other.apply(raw: await rows((0..<20).map { ("192.0.2.\(100 + $0)", reply(location: "http://[fd12:\(String(repeating: "0", count: 1 + $0 % 4))::1]/\($0).xml")) }))
        #expect(v6.fetches.count + v6.probed.count == 8)
    }

    @Test(arguments: ["127.0.0.1", "127.9.9.9", "[::1]", "[0:0:0:0:0:0:0:1]", "10.10.30.5", "0127.0.0.1", "010.010.030.005", "[::ffff:127.0.0.1]", "[::ffff:10.10.30.5]"]) func thisPhoneIsNeverAsked(host: String) async throws {
        let log = Log(), vm = viewModel(log), url = "http://\(host):8080/d.xml"
        vm.apply(raw: await rows([(b, reply(location: url))]))
        #expect(log.fetches.isEmpty && log.probed.isEmpty && vm.devices.map(\.ipAddress) == [b])
        let sender = try device(vm, b)
        #expect(values(sender, DeviceFact.incomplete) == ["Not asked: the address is this phone's own"] && sender.ssdpLocations == [url])
    }

    /// Other parsers read these as 127.0.0.1, so they must never be sent, nor get a row of their own.
    @Test(arguments: ["127.1", "2130706433", "0x7f.0.0.1", "0177.0.0.1"]) func anOddSpellingIsNeverAsked(host: String) async throws {
        let log = Log(), vm = viewModel(log), url = "http://\(host)/d.xml"
        vm.apply(raw: await rows([(b, reply(location: url))]))
        let isDecimal = host == "0177.0.0.1"
        #expect(log.probed.isEmpty && log.fetches == (isDecimal ? ["177.0.0.1 http://177.0.0.1/d.xml"] : []), "what is asked is the address that was checked")
        #expect(vm.devices.map(\.ipAddress) == (isDecimal ? ["177.0.0.1", b] : [b]))
        #expect(try values(device(vm, b), "LOCATION") == [url])
        let refused = await SSDPDescriptionFetcher().fetch(locationURL: try #require(URL(string: url)), timeout: 1)
        #expect(refused.reply == nil)
    }

    @Test func oneAddressIsOneRowHoweverItIsWritten() async throws {
        let log = Log(), vm = viewModel(log)
        let v4 = ["192.0.2.40", "192.000.002.040", "0192.0.2.40", "[::ffff:192.0.2.40]", "[::FFFF:c000:228]"], v6 = ["[fd12::1]", "[FD12:0:0::1]", "[fd12:0000::0001]"]
        vm.apply(raw: await rows((v4 + v6).enumerated().flatMap { index, host in
            (0..<4).map { (sender: b, data: reply(usn: "uuid:\(index)-\($0)", location: "http://\(host)/\($0).xml")) }
        }))
        #expect(vm.devices.map(\.ipAddress) == [a, b, "fd12::1"])
        #expect(log.fetches.count + log.probed.count == 8 && log.fetches.allSatisfy { $0.contains("http://\(a)/") || $0.contains("http://[fd12::1]/") })
        #expect(try values(device(vm, b), "LOCATION").count == 32 && device(vm, b).ssdpLocations.count == 32)
        // A device that writes its own address oddly names itself.
        vm.apply(raw: await rows([(b, reply(location: "http://192.0.2.041/d.xml"))]))
        #expect(try vm.devices.count == 1 && device(vm, b).ssdpLocations.isEmpty)
    }

    @Test func aDescriptionIsStoredAtTheAddressItCameFrom() async throws {
        let log = Log(), vm = viewModel(log)
        func host(_ ip: String) -> NetworkScanner.Device {
            let row = NetworkScanner.Device(serviceName: ip, serviceDomain: "local.", serviceType: "_http._tcp")
            (row.resolvedIPAddress, row.hostName, row.resolveSettled) = (ip, "h.local.", true)
            return row
        }
        // The second merge knows both addresses as this host's from the first.
        vm.apply(raw: [host(a), host(b)])
        vm.apply(raw: [host("169.254.7.7")] + (await rows([(a, reply()), (b, reply(location: "http://\(b)/d.xml"))])))
        #expect(vm.devices.count == 1 && log.fetches == ["\(b) http://\(b)/d.xml"])
    }

    @Test func onlyTheGatewayNamesItsRootDevice() async throws {
        let vm = viewModel(), gateway = "10.10.30.1", other = "10.10.30.2", root = "::upnp:rootdevice"
        func udns() -> [String]? { vm.seedScanStart(Date()); return vm.lanScanInput()?.network?.gatewayUDNs }
        func describe(_ ip: String, _ udn: String) throws {
            let xml = "<root><device><UDN>\(udn)</UDN><deviceList><device><UDN>uuid:part</UDN></device></deviceList></device></root>"
            let reply = LANReply(url: try #require(URL(string: "http://\(ip)/d.xml")), data: Data(xml.utf8), status: 200, headers: [], incomplete: nil)
            vm.ingestEnrichment(ip: ip, enrichments: DeviceEnrichmentCoordinator.enrichments(description: (SSDPDeviceDescription.parse(reply.data), reply)), completesProbeSet: false)
        }
        let named = [(other, reply(usn: "uuid:claimed\(root)", location: "http://\(gateway)/d.xml"))]
        vm.apply(raw: await rows(named))
        #expect(udns() == [], "another sender's word is no proof")
        try describe(other, "uuid:other")
        #expect(udns() == [])
        try describe(gateway, "uuid:gw")
        #expect(udns() == ["uuid:gw"])
        vm.apply(raw: await rows(named + [(gateway, reply(usn: "uuid:own\(root)", location: "http://\(other)/d.xml"))]))
        #expect(udns() == ["uuid:gw", "uuid:own"])
    }

    @Test func aSenderIsNotNamedToItself() async throws {
        let vm = viewModel(), url = try #require(URL(string: "http://\(b)/d.xml"))
        vm.apply(raw: await rows([(b, reply(location: url.absoluteString))]))
        vm.ingestEnrichment(ip: b, enrichments: [], completesProbeSet: false, unanswered: url)
        #expect(try values(device(vm, b), DeviceFact.incomplete) == ["Did not answer"])
    }

    @Test func anErrorPageIsKept() async throws {
        let page = "<html><h1>Acme 404</h1></html>"
        let (listener, url) = try await serve(Data("HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: \(page.count)\r\n\r\n\(page)".utf8))
        defer { listener.cancel() }
        let answer = await SSDPDescriptionFetcher().fetch(locationURL: url, timeout: 5)
        let facts = DeviceEnrichmentCoordinator.enrichment(reply: try #require(answer.reply), wasRead: answer.info != nil).facts
        #expect(facts.filter { $0.part == .page && !$0.isMain }.map { "\($0.label): \($0.value)" } == ["Body /desc.xml?x=1: \(page)"])
    }

    @Test func heldDescriptionsAreAllSent() async throws {
        let log = Log(), vm = viewModel(log, arp: { _ in .missing }), ip = "10.10.30.40"
        let sweep = NetworkScanner.Device(serviceName: ip, serviceDomain: "local", serviceType: "_x._tcp")
        (sweep.resolvedIPAddress, sweep.resolveSettled) = (ip, true)
        vm.apply(raw: [sweep] + (await rows([(ip, reply(location: "http://\(ip)/1.xml")), (ip, reply(location: "http://\(ip)/2.xml"))])))
        #expect(log.fetches.isEmpty)
        for _ in 0..<200 where log.fetches.count < 2 { try await Task.sleep(for: .milliseconds(10)) }
        #expect(log.fetches == ["\(ip) http://\(ip)/1.xml", "\(ip) http://\(ip)/2.xml"])
        vm.ingestEnrichment(ip: ip, enrichments: [], portStates: .init(refused: [80]))
        vm.recheck(try device(vm, ip))
        for _ in 0..<200 where log.fetches.count < 3 { try await Task.sleep(for: .milliseconds(10)) }
        #expect(log.fetches.count == 3, "the probe set asks for the first one again, and the second is sent beside it")
    }

    @Test func aHostNameIsNotAsked() async throws {
        let log = Log(), vm = viewModel(log)
        let raw = await rows([(b, reply(location: "http://tv.example.com:8080/d.xml", server: "Acme/1"))])
        vm.apply(raw: raw)
        #expect(log.fetches.isEmpty && vm.devices.map(\.ipAddress) == [b] && vm.unattachedServices.map(\.name) == ["Acme/1"])
        #expect(try device(vm, b).facts.first { $0.source == .ssdpDescription }.map { "\($0.origin ?? "-") \($0.value)" } == "LOCATION tv.example.com:8080 Not asked: the host is a name, not an address")
    }

    // MARK: - Fetches

    /// Answers one connection with `reply` and closes it, or leaves it open.
    private func serve(_ reply: Data, closes: Bool = true) async throws -> (listener: NWListener, url: URL) {
        let listener = try NWListener(using: .tcp, on: .any)
        listener.newConnectionHandler = { connection in
            connection.start(queue: .global())
            connection.receive(minimumIncompleteLength: 1, maximumLength: 4_096) { _, _, _, _ in
                connection.send(content: reply, contentContext: .finalMessage, isComplete: closes, completion: .contentProcessed { _ in })
            }
        }
        await withCheckedContinuation { ready in
            listener.stateUpdateHandler = { if case .ready = $0 { ready.resume() } }
            listener.start(queue: .global())
        }
        let port = try #require(listener.port).rawValue
        return (listener, try #require(URL(string: "http://127.0.0.1:\(port)/desc.xml?x=1")))
    }

    private let start = "<root><device><friendlyName>TV</friendlyName><modelName>AC-1</modelName>"

    @Test func aLongDescriptionIsReadToTheLimit() async throws {
        let body = Data(start.utf8) + Data(repeating: 32, count: 300_000)
        let (listener, url) = try await serve(Data("HTTP/1.1 200 OK\r\nContent-Length: \(body.count)\r\n\r\n".utf8) + body)
        defer { listener.cancel() }
        let answer = await SSDPDescriptionFetcher().fetch(locationURL: url, timeout: 5)
        #expect(answer.info?.modelName == "AC-1" && answer.reply?.incomplete == "Cut at 256 KB of 293 KB" && (262_000...262_144).contains(answer.reply?.data.count ?? 0))
    }

    @Test(arguments: [true, false]) func aDescriptionThatStopsKeepsItsStart(closes: Bool) async throws {
        let (listener, url) = try await serve(Data("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 9000\r\n\r\n\(start)".utf8), closes: closes)
        defer { listener.cancel() }
        let answer = await SSDPDescriptionFetcher().fetch(locationURL: url, timeout: 1)
        #expect(answer.info?.modelName == "AC-1" && answer.reply?.incomplete == (closes ? "Closed early" : "Ended at the timeout") + ", 72 of 9,000 bytes")
    }

    @Test func aBodyThatArrivesWithTheCloseIsNeverLost() async throws {
        let (listener, url) = try await serve(Data("HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n\(start)".utf8))
        defer { listener.cancel() }
        let models = await withTaskGroup(of: String?.self) { group in
            for _ in 0..<60 { group.addTask { await SSDPDescriptionFetcher().fetch(locationURL: url, timeout: 2).info?.modelName } }
            return await group.reduce(into: [String?]()) { $0.append($1) }
        }
        #expect(models.count == 60 && models.allSatisfy { $0 == "AC-1" })
    }

    @Test func aShortReplyIsKeptAsSent() async throws {
        let (listener, url) = try await serve(Data("HTTP/1.1 200 Fine\r\nx-ACME-id: 7\r\nSet-Cookie: a=1\r\nset-cookie: b=2\r\nContent-Length: 90\r\n\r\nshort".utf8))
        defer { listener.cancel() }
        let reply = try #require(await SSDPDescriptionFetcher().fetch(locationURL: url, timeout: 2).reply)
        #expect(reply.headers.map(\.name) == ["x-ACME-id", "Set-Cookie", "set-cookie", "Content-Length"] && reply.data == Data("short".utf8))
        #expect(DeviceEnrichmentCoordinator.enrichment(reply: reply, wasRead: false).facts.first?.value == "HTTP/1.1 200 Fine")
    }

    @Test func aChunkedBodyIsJoinedAndARedirectIsNotFollowed() async throws {
        let (chunked, url) = try await serve(Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".utf8), closes: false)
        defer { chunked.cancel() }
        #expect(try await LANFetch.data(for: URLRequest(url: url, timeoutInterval: 2)).data == Data("hello".utf8))
        let (moved, start) = try await serve(Data("HTTP/1.1 302 Found\r\nLocation: \(url.absoluteString)\r\nContent-Length: 0\r\n\r\n".utf8))
        defer { moved.cancel() }
        #expect(try await LANFetch.data(for: URLRequest(url: start, timeoutInterval: 2)).status == 302)
    }

    @Test func aFetchEndsWhenItIsCancelledOrRefused() async throws {
        let (listener, url) = try await serve(Data("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n".utf8), closes: false)
        let begun = Date(), fetch = Task { try await LANFetch.data(for: URLRequest(url: url, timeoutInterval: 9)) }
        try await Task.sleep(for: .milliseconds(200))
        fetch.cancel()
        await #expect(throws: CancellationError.self) { try await fetch.value }
        listener.cancel()
        try await Task.sleep(for: .milliseconds(200))
        await #expect(throws: (any Error).self) { try await LANFetch.data(for: URLRequest(url: url, timeoutInterval: 9)) }
        #expect(Date().timeIntervalSince(begun) < 4)
    }

    @Test func aRequestIsWrittenWhole() throws {
        var request = URLRequest(url: try #require(URL(string: "http://[fe80::1%25en0]:8080/a%20b?x=1%0d%0aY:2#c")))
        request.httpMethod = "POST"
        request.setValue("1", forHTTPHeaderField: "X-JNAP-Action")
        request.httpBody = Data("{}".utf8)
        #expect(String(data: LANFetch.bytes(of: request), encoding: .utf8) == "POST /a%20b?x=1%0d%0aY:2 HTTP/1.1\r\nHost: [fe80::1]:8080\r\nAccept: */*\r\nConnection: close\r\nX-JNAP-Action: 1\r\nContent-Length: 2\r\n\r\n{}")
        let plain = URLRequest(url: try #require(URL(string: "http://192.0.2.1")))
        #expect(String(data: LANFetch.bytes(of: plain), encoding: .utf8) == "GET / HTTP/1.1\r\nHost: 192.0.2.1\r\nAccept: */*\r\nConnection: close\r\n\r\n")
    }

    @Test func aFailedFetchIsAFactOfItsPort() async throws {
        let (listener, url) = try await serve(Data("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=x\r\nX-Empty:\r\nContent-Length: 0\r\n\r\n".utf8))
        defer { listener.cancel() }
        let answer = await SSDPDescriptionFetcher().fetch(locationURL: url, timeout: 5)
        let fetched = DeviceEnrichmentCoordinator.enrichment(reply: try #require(answer.reply), wasRead: answer.info != nil)
        let port = try #require(url.port)
        #expect(answer.info == nil && fetched.source == .portBanner && fetched.manufacturer == nil && fetched.openPorts == [port])
        #expect(fetched.facts.map { "\($0.label): \($0.value)" }.sorted() == ["Content-Length: 0", "Status /desc.xml?x=1: HTTP/1.1 401 Unauthorized", "WWW-Authenticate: Basic realm=x", "X-Empty: (empty)"])
        #expect(fetched.facts.allSatisfy { $0.port == port && ($0.isDeviceLabel ? $0.part == .header : $0.part == .other) })

        let wifi = DeviceEnrichment(mac: nil, manufacturer: "Google", inferredOS: nil, openPorts: [], source: .googleWifiDiscovery)
        let scanned = DeviceEnrichment(mac: nil, manufacturer: "Acme", inferredOS: nil, openPorts: [port], source: .portBanner,
                                       facts: [DeviceFact(label: "WWW-Authenticate", value: "Basic realm=x", source: .portBanner, port: port, part: .header)].compactMap { $0 })
        let merged = merge(existing: EnrichedFields(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: []), incoming: [fetched, scanned, wifi])
        #expect(merged.manufacturer == "Google" && merged.facts.filter { $0.label.lowercased() == "www-authenticate" }.map(\.label) == ["WWW-Authenticate"])
        #expect(merged.facts.count == 4)
    }

    @Test func aPageInsteadOfADescriptionIsKept() async throws {
        let (listener, url) = try await serve(Data("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nno page".utf8))
        defer { listener.cancel() }
        let answer = await SSDPDescriptionFetcher().fetch(locationURL: url, timeout: 5)
        let facts = DeviceEnrichmentCoordinator.enrichment(reply: try #require(answer.reply), wasRead: answer.info != nil).facts
        #expect(facts.filter { $0.part != .header }.map { "\($0.label): \($0.value)" } == ["Status /desc.xml?x=1: HTTP/1.1 200 OK", "Body /desc.xml?x=1: no page"])
    }
}
