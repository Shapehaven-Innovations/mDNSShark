// mDNSShark/Discovery/DeviceEnrichmentCoordinator.swift
import Foundation
import Combine
import DeviceFingerprint
import os

/// Fans the seven active probes out per discovered IP, each gated by one
/// shared ProbeConcurrencyLimiter (global cap across every probe type and
/// every IP, never per-IP) and, for the UDP probes, one shared
/// UDPSendPacer (minimum spacing between sends). The ARP read is not part
/// of the fan-out: `NetworkScanViewModel` reads it first through
/// `ARPGate` and passes the MAC in. Publishes each IP's
/// collected DeviceEnrichment results as they complete; NetworkScanViewModel
/// folds them into the matching DiscoveredDevice via DeviceFingerprint.merge.
///
/// Marked `@MainActor` because its only caller (`NetworkScanViewModel`) is
/// itself MainActor-isolated, and because `activeTasks` (the in-flight-task
/// tracking `cancelAll()` needs) has to live in one consistent isolation
/// domain to be mutated safely both from `enrich`/`enrichDescription`/
/// `enrichGoogleWifi` (synchronous calls from the view model) and from each task's own cleanup
/// when it finishes. This does not push actual network I/O onto the main
/// thread: the probe types themselves (`UbiquitiDiscoveryProbe`,
/// `NetBIOSProbe`, etc.) are plain, non-isolated classes, so their socket
/// work still runs off the main actor; only the thin orchestration here is
/// main-actor-isolated.
@MainActor
final class DeviceEnrichmentCoordinator {
    /// One probe delivery for an address. `completesProbeSet` is true only for `enrich()`'s full fan-out, so the view model
    /// can tell a settled device from one that only has a partial description or Google Wifi answer so far.
    struct Result {
        let ip: String
        let enrichments: [DeviceEnrichment]
        let completesProbeSet: Bool
        /// The UPnP `friendlyName` from a device description, when one answered; a display-name candidate, not an enrichment field.
        var upnpName: String? = nil
        /// The computer name of a NetBIOS answer, also a display-name candidate.
        var netBIOSName: String?
        /// What the ports did, nil when this probe set did not scan them.
        var portStates: PortStates?
        /// How fast the device answered the port scan, nil when it did not.
        var replyTime: TimeInterval?
        /// The description that was asked for and got no answer.
        var unanswered: URL?
    }

    let results = PassthroughSubject<Result, Never>()

    private let limiter = ProbeConcurrencyLimiter(maxConcurrent: 32)
    private let udpPacer = UDPSendPacer(minimumSpacing: .milliseconds(15))

    /// ASUS's reply is a UDP broadcast the OS drops without
    /// `com.apple.developer.networking.multicast`, which is now approved and
    /// present in both `.entitlements` files.
    private let asusEntitlementAvailable = true

    private let ubiquitiProbe = UbiquitiDiscoveryProbe()
    private let asusProbe = ASUSDiscoveryProbe()
    private let jnapHnapProbe = JNAPHNAPProbe()
    private let googleWifiProbe = GoogleWifiStatusProbe()
    private let netBIOSProbe = NetBIOSProbe()
    private let ttlProbe = TTLProbe()
    private let ssdpFetcher = SSDPDescriptionFetcher()
    private let logger = Logger(subsystem: "com.mDNSShark", category: "DeviceEnrichmentCoordinator")

    private let probeTimeout: TimeInterval = 1.5
    /// Reply wait for the ARP gate's one NBSTAT trigger; the ARP entry it creates needs only the exchange, not a full probe wait.
    private let arpTriggerTimeout: TimeInterval = 0.5
    private let fetchTimeout: TimeInterval = 2.5
    /// 2026-09-20: raised from 1.0s. PortScanner marks an HTTP-shaped port
    /// (80/443/8080/8443) open the moment its TCP handshake reaches
    /// `.ready`, even if the GET response hasn't arrived yet (`banner: nil`
    /// in that case). Confirmed on real hardware (GL.iNet GL-MT6000): ports
    /// were correctly found open, but manufacturer/OS stayed Unknown
    /// despite `BannerHeuristic` already recognizing "gl.inet"/"gl-inet":
    /// 1.0s wasn't enough time for a JS-heavy custom router web UI to
    /// finish serving its page before the timeout cut the read off.
    private let portScanTimeout: TimeInterval = 4.0
    /// Per-attempt budget for JNAPHNAPProbe's JNAP try and its HNAP
    /// fallback; worst case (neither answers) holds the limiter slot for
    /// roughly 2x this, same order as fetchTimeout.
    private let jnapHnapAttemptTimeout: TimeInterval = 1.0
    /// Single-request budget for GoogleWifiStatusProbe - one plain GET, no
    /// fallback attempt, so this is a straight per-call timeout (unlike
    /// jnapHnapAttemptTimeout's ~2x worst case).
    private let googleWifiTimeout: TimeInterval = 1.5

    /// In-flight `enrich`/`enrichDescription`/`enrichGoogleWifi` tasks, keyed by a locally
    /// generated id so each task can remove itself when it finishes without
    /// relying on `Task` being storable in a `Set` by identity. `cancelAll()`
    /// cancels and clears everything still running; called whenever a
    /// fresh scan starts so a previous scan's still-running probes can never
    /// race or deliver results into the new scan's state.
    private var activeTasks: [UUID: Task<Void, Never>] = [:]
    /// What the ARP gate's NBSTAT datagram brought back, kept for the probe set that follows it.
    private var triggerAnswers: [String: UDPAnswers<NetBIOSReply>] = [:]

    /// Fire all seven probes for one IP concurrently and publish the combined
    /// results, with the ARP gate's `arpMAC` as the ARP fact, once every
    /// probe has either answered or timed out. Callers run the
    /// ARP gate first. Safe to
    /// call many times concurrently for different IPs; the shared limiter
    /// is what keeps total outbound traffic bounded, not caller discipline.
    ///
    /// Guarded at the top by the same LAN-local check `SSDPDescriptionFetcher`
    /// applies to its own fetch: `ip` here can originate from an
    /// attacker-controlled SSDP LOCATION header or an mDNS-resolved hostname,
    /// and every one of the seven probes below (including PortScanner's
    /// NWConnection, which accepts a hostname and would trigger a DNS
    /// lookup) must never fire against an address outside the
    /// private/link-local/loopback ranges; this is the single choke point
    /// every enrichment path goes through. `JNAPHNAPProbe` applies the same
    /// guard again internally since it targets `ip` directly rather than
    /// going through this call site.
    func enrich(ip: String, locationURL: URL?, arpMAC: String?, cameraHint: Bool = false) {
        guard SSDPDescriptionFetcher.isLANLocalAddress(ip) else {
            logger.debug("enrich: refusing non-LAN-local ip \(ip, privacy: .public)")
            return
        }
        let taskID = UUID()
        let task = Task {
            defer { activeTasks.removeValue(forKey: taskID) }
            async let ubiquiti = limitedUbiquitiProbe(ip: ip)
            async let asus = asusEntitlementAvailable ? limitedASUSProbe(ip: ip) : nil
            async let jnapHnap = limitedJNAPHNAPProbe(ip: ip)
            async let netbios = limitedNetBIOSProbe(ip: ip)
            async let ttl = limitedTTLProbe(ip: ip)
            async let ssdp = limitedSSDPFetch(locationURL: locationURL)
            async let ports = limitedPortScan(ip: ip, cameraHint: cameraHint)

            var enrichments: [DeviceEnrichment] = []
            let ubiquitiAnswers = await ubiquiti
            enrichments += ubiquitiAnswers.own.map(Self.enrichment(ubiquiti:))
            enrichments += Self.incomplete(ubiquitiAnswers.incomplete, .ubiquitiDiscovery) + ownUnread(ubiquitiAnswers.unread, ip: ip, .ubiquitiDiscovery)
            for other in ubiquitiAnswers.others { sendPartial(ip: other.ip, Self.enrichment(ubiquiti: other.answer)) }
            let asusAnswers = await asus ?? UDPAnswers()
            enrichments += asusAnswers.own.map(Self.enrichment(asus:))
            enrichments += Self.incomplete(asusAnswers.incomplete, .asusDiscovery) + ownUnread(asusAnswers.unread, ip: ip, .asusDiscovery)
            for other in asusAnswers.others { sendPartial(ip: other.ip, Self.enrichment(asus: other.answer)) }
            let router = await jnapHnap
            enrichments += Self.enrichments(router: router.info, replies: router.replies)
            // The three NBSTAT questions are one: a datagram can get lost, and a second reply can hold more names.
            var netBIOSAnswers = triggerAnswers.removeValue(forKey: ip) ?? UDPAnswers()
            netBIOSAnswers.add(await netbios)
            let ttlAnswer = await ttl
            netBIOSAnswers.add(ttlAnswer.answers)
            let netBIOS = Self.enrichment(netBIOS: netBIOSAnswers.own, ttl: ttlAnswer.ttl, incomplete: netBIOSAnswers.incomplete)
            enrichments += [netBIOS].compactMap { $0 } + ownUnread(netBIOSAnswers.unread, ip: ip, .netBIOS)
            sendOthers(netBIOSAnswers)
            // Read by the ARP gate before this fan-out started. manufacturer comes from the same OUI table the NetBIOS-sourced mac
            // above resolves through; arpTableLookup is just another path to a real mac, not a different kind of signal.
            if let mac = arpMAC {
                enrichments.append(DeviceEnrichment(mac: mac, manufacturer: OUIDatabase.shared.manufacturer(for: mac), inferredOS: nil,
                                                     openPorts: [], source: .arpTableLookup))
            }
            if let os = ttlAnswer.ttl.flatMap(guessOSFamily) {
                enrichments.append(DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: os,
                                                     openPorts: [], source: .ttlGuess))
            }
            let description = await ssdp
            var upnpName = description?.info?.friendlyName
            enrichments += Self.enrichments(description: description)
            let scan = await ports
            let scannedPorts = scan.open
            if !scannedPorts.isEmpty {
                enrichments.append(Self.enrichment(ports: scannedPorts))
            }

            // Boards with this chip often serve a description without announcing it over SSDP.
            if upnpName == nil, let url = Self.unannouncedDescriptionURL(ip: ip, mac: arpMAC, openPorts: scannedPorts.map(\.port),
                                                                         described: enrichments.contains { $0.source == .ssdpDescription }),
               let answer = await limitedSSDPFetch(locationURL: url) {
                upnpName = answer.info?.friendlyName
                enrichments += Self.enrichments(description: answer)
            }

            // A scan restart cancels this task; its late answer must not land in the new scan's state.
            guard !Task.isCancelled else { return }
            results.send(Result(ip: ip, enrichments: enrichments, completesProbeSet: true, upnpName: upnpName, netBIOSName: Self.computerName(netBIOSAnswers.own),
                                portStates: scan.states, replyTime: scan.replyTime,
                                unanswered: description?.reply == nil ? locationURL : nil))
        }
        activeTasks[taskID] = task
    }

    /// Narrower entry point dedicated to the SSDP device-description fetch.
    /// `enrich()` fires exactly once per IP (Ruling 14), using whichever
    /// `Device` was first-seen for it, but the local port-80 subnet sweep
    /// often discovers an IP (with no `locationURL` yet) around the same
    /// time the SSDP reply for that same IP arrives, so `enrich()`'s
    /// one-shot call frequently fires with `locationURL: nil` and the SSDP
    /// description never gets fetched even though a later `Device` update
    /// for the same IP does carry a valid `locationURL`. `NetworkScanViewModel`
    /// calls this once for each further `locationURL`, whether or not
    /// `enrich()` already fired for that IP via an earlier row.
    func enrichDescription(ip: String, locationURL: URL) {
        guard SSDPDescriptionFetcher.isLANLocalAddress(ip) else {
            logger.debug("enrichDescription: refusing non-LAN-local ip \(ip, privacy: .public)")
            return
        }
        let taskID = UUID()
        let task = Task {
            defer { activeTasks.removeValue(forKey: taskID) }
            let answer = await limitedSSDPFetch(locationURL: locationURL)
            guard !Task.isCancelled else { return }
            results.send(Result(ip: ip, enrichments: Self.enrichments(description: answer), completesProbeSet: false, upnpName: answer?.info?.friendlyName,
                                unanswered: answer?.reply == nil ? locationURL : nil))
        }
        activeTasks[taskID] = task
    }

    /// Narrower entry point dedicated to the Google Wifi status probe.
    /// Not part of `enrich()`'s fan-out because firing it requires knowing
    /// the mDNS service type (`_googlecast._tcp`) that flagged this host as
    /// Google Cast-capable, a signal only `NetworkScanViewModel` tracks.
    /// Callers must only invoke this for hosts already carrying that hint,
    /// the same anti-speculative-traffic discipline as `enrichDescription`.
    func enrichGoogleWifi(ip: String) {
        guard SSDPDescriptionFetcher.isLANLocalAddress(ip) else {
            logger.debug("enrichGoogleWifi: refusing non-LAN-local ip \(ip, privacy: .public)")
            return
        }
        let taskID = UUID()
        let task = Task {
            defer { activeTasks.removeValue(forKey: taskID) }
            let answer = await limitedGoogleWifiProbe(ip: ip)
            guard let reply = answer.reply, !Task.isCancelled else { return }
            let received = Self.enrichment(reply: reply, wasRead: answer.info != nil)
            guard let info = answer.info else { return sendPartial(ip: ip, received) }
            // Deliberately NOT surfacing modelId/hardwareId as inferredOS:
            // this endpoint's real values are undocumented by Google and the
            // community-observed shape for modelId is a board codename
            // ("MISTRAL"), not a human-readable name - and hardwareId
            // includes a per-unit serial. Since this source is ground truth
            // (unconditionally overrides existing fields in merge()),
            // surfacing either would silently replace the already-correct,
            // human-readable name inferOS() derives from the device's own
            // mDNS "md" TXT record ("Nest Wifi") with a codename or serial
            // number. manufacturer alone is the one field this endpoint's
            // mere presence confirms with confidence.
            let enrichment = DeviceEnrichment(mac: nil, manufacturer: "Google", inferredOS: nil,
                                               openPorts: [], source: .googleWifiDiscovery, facts: Self.facts(googleWifi: info))
            results.send(Result(ip: ip, enrichments: [enrichment, received], completesProbeSet: false))
        }
        activeTasks[taskID] = task
    }

    /// One GET to a Samsung-made device; callers send it at most once per device and scan.
    func enrichSamsungTV(ip: String) {
        let taskID = UUID()
        activeTasks[taskID] = Task {
            defer { activeTasks.removeValue(forKey: taskID) }
            await limiter.acquire()
            let answer = await SamsungTVProbe.probe(ip: ip, timeout: googleWifiTimeout)
            await limiter.release()
            guard let reply = answer.reply, !Task.isCancelled else { return }
            let received = Self.enrichment(reply: reply, wasRead: answer.info != nil)
            guard let info = answer.info else { return sendPartial(ip: ip, received) }
            results.send(Result(ip: ip, enrichments: [Self.enrichment(samsungTV: info), received], completesProbeSet: false, upnpName: info.name))
        }
    }

    /// The ARP gate's last resort for a host still missing from the ARP table: one NBSTAT datagram, so the kernel resolves the
    /// address. What comes back joins the probe set of that address.
    func arpTrigger(ip: String) async {
        guard SSDPDescriptionFetcher.isLANLocalAddress(ip) else { return }
        await limiter.acquire()
        defer { Task { await limiter.release() } }
        let answers = await netBIOSProbe.probe(ip: ip, pacer: udpPacer, timeout: arpTriggerTimeout)
        // A scan restart cancels the gate; its late answer must not land in the new scan's state.
        guard !Task.isCancelled else { return }
        triggerAnswers[ip] = answers
    }

    /// An answer from an address that was not the one asked, stored under its own address.
    private func sendPartial(ip: String, _ enrichment: DeviceEnrichment?, netBIOSName: String? = nil) {
        guard let enrichment, !Task.isCancelled else { return }
        results.send(Result(ip: ip, enrichments: [enrichment], completesProbeSet: false, netBIOSName: netBIOSName))
    }

    /// The replies nothing could read, for the address that was asked. Those of another address are sent there.
    private func ownUnread(_ replies: [(ip: String, text: String)], ip: String, _ source: EnrichmentSource) -> [DeviceEnrichment] {
        let byAddress = Dictionary(grouping: replies, by: \.ip).mapValues { Self.enrichment(unread: $0.map(\.text), source) }
        for (address, enrichment) in byAddress where address != ip { sendPartial(ip: address, enrichment) }
        return [byAddress[ip]].compactMap { $0 }
    }

    /// A reply of the router to a name question that is no answer to it.
    func noteUnreadDNS(router: String, _ text: String) { sendPartial(ip: router, Self.enrichment(unread: [text], .reverseDNS)) }

    private func sendOthers(_ answers: UDPAnswers<NetBIOSReply>) {
        for (ip, replies) in Dictionary(grouping: answers.others, by: \.ip) {
            let replies = replies.map(\.answer)
            sendPartial(ip: ip, Self.enrichment(netBIOS: replies), netBIOSName: Self.computerName(replies))
        }
    }

    /// The path Espressif's own SSDP library serves its description at. Asked only of devices with that chip and an open port 80,
    /// so no other device gets a request it did not invite.
    static func unannouncedDescriptionURL(ip: String, mac: String?, openPorts: [Int], described: Bool) -> URL? {
        guard !described, openPorts.contains(80), !ip.contains(":"),
              let maker = mac.flatMap(OUIDatabase.shared.manufacturer(for:)), MakerTypeHint.isChipMaker(maker) else { return nil }
        return URL(string: "http://\(ip)/description.xml")
    }

    // MARK: received values

    /// The open ports as one enrichment. The lowest port that names a maker or a system wins, and the others stay beside it.
    static func enrichment(ports: [ScannedPort]) -> DeviceEnrichment {
        let ports = ports.sorted { $0.port < $1.port }
        let received = facts(ports: ports)
        let guesses = ports.compactMap { p in p.banner.map { (port: p.port, guess: guessFromBanner($0)) } }
        let makers = guesses.compactMap { g in g.guess.manufacturer.map { SourcedValue(value: $0, source: .portBanner, port: g.port) } }
        let systems = guesses.compactMap { g in g.guess.os.map { SourcedValue(value: $0, source: .portBanner, port: g.port) } }
        return DeviceEnrichment(mac: nil, manufacturer: makers.first?.value, inferredOS: systems.first?.value, openPorts: ports.map(\.port), source: .portBanner,
                                httpRedirectByPort: Dictionary(ports.compactMap { p in p.redirectLocation.map { (p.port, $0) } }, uniquingKeysWith: { first, _ in first }),
                                facts: received.facts, certificatesByPort: received.certificates, guesses: systems, makerGuesses: makers)
    }

    /// What each open port said, and the certificates the TLS ports showed.
    static func facts(ports: [ScannedPort]) -> (facts: [DeviceFact], certificates: [Int: TLSCertificateSummary]) {
        var facts: [DeviceFact?] = []
        var certificates: [Int: TLSCertificateSummary] = [:]
        for p in ports.sorted(by: { $0.port < $1.port }) {
            func fact(_ label: String, _ value: String?) { facts.append(DeviceFact(label: label, value: value, source: .portBanner, port: p.port)) }
            if let certificate = p.certificate { certificates[p.port] = certificate }
            if let http = p.httpInfo { facts += http.facts(port: p.port) }
            fact(DeviceFact.incomplete, p.incomplete)
            if let rtsp = p.rtsp {
                fact(DeviceFact.status, rtsp.statusLine)
                fact("Server", rtsp.server)
                fact("Methods", rtsp.publicMethods)
                for header in rtsp.otherHeaders {
                    facts.append(DeviceFact(label: header.name, value: header.value.isEmpty ? "(empty)" : header.value, source: .portBanner, port: p.port, part: .header, isDeviceLabel: true))
                }
                facts.append(DeviceFact(label: "Body", value: rtsp.body, source: .portBanner, port: p.port, part: .page))
                for (index, auth) in rtsp.wwwAuthenticate.enumerated() { fact(index == 0 ? "Auth" : "Auth \(index + 1)", auth) }
            } else {
                fact("Banner", p.rawBanner)
                fact("Banner (hex)", p.bannerHex)
            }
            fact(DeviceFact.tlsError, p.tlsError)
            fact("TLS version", p.tls?.version)
            fact("Cipher", p.tls?.cipher)
            fact("ALPN", p.tls?.alpn)
            fact("Text before version", p.preamble.joined(separator: "\n"))
            if let ssh = p.ssh {
                func both(_ label: String, _ toServer: [String], _ toClient: [String]) {
                    fact(label, toServer.joined(separator: ", "))
                    if toClient != toServer { fact("\(label) to client", toClient.isEmpty ? "(empty)" : toClient.joined(separator: ", ")) }
                }
                fact("Key exchange", ssh.keyExchange.joined(separator: ", "))
                fact("Host keys", ssh.hostKeys.joined(separator: ", "))
                both("Ciphers", ssh.ciphersToServer, ssh.ciphersToClient)
                both("MACs", ssh.macsToServer, ssh.macsToClient)
                both("Compression", ssh.compression, ssh.compressionToClient)
                fact("Languages", ssh.languages.joined(separator: ", "))
                fact("First packet follows", ssh.firstPacketFollows ? "yes" : nil)
                fact(DeviceFact.legacySSH, SSHKexInit.legacy(in: ssh.keyExchange + ssh.hostKeys + ssh.ciphers + ssh.macs).joined(separator: ", "))
            }
        }
        return (facts.compactMap { $0 }, certificates)
    }

    static func enrichment(ubiquiti r: UbiquitiDiscoveryReply) -> DeviceEnrichment {
        DeviceEnrichment(mac: r.mac, manufacturer: "Ubiquiti Networks Inc.", inferredOS: r.model.map { "UniFi (\($0))" } ?? "UniFi OS",
                         openPorts: [], source: .ubiquitiDiscovery, facts: facts(ubiquiti: r))
    }

    static func enrichment(asus r: ASUSDiscoveryReply) -> DeviceEnrichment {
        DeviceEnrichment(mac: r.mac, manufacturer: "ASUS", inferredOS: r.model.map { "ASUS (\($0))" }, openPorts: [], source: .asusDiscovery, facts: facts(asus: r))
    }

    static func enrichment(samsungTV r: SamsungTVInfo) -> DeviceEnrichment {
        DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: r.os.map { "\($0) (Samsung)" }, openPorts: [], source: .samsungTV,
                         facts: facts(.samsungTV, r.leaves, [("Name", r.name, "name"), ("Model", r.model, "modelName"), ("OS", r.os, "OS")]), otherMACs: [r.wifiMAC].compactMap { $0 })
    }

    /// What each request got, and the device information when the last one gave it, else why not.
    static func enrichments(router info: JNAPHNAPInfo?, replies: [LANReply]) -> [DeviceEnrichment] {
        let received = replies.map { reply in
            var answer = enrichment(reply: reply, wasRead: info != nil && reply.url == replies.last?.url)
            answer.facts += [DeviceFact(label: "Result", value: JNAPHNAPParser.refusal(reply.data), source: .portBanner, port: reply.url.servicePort, origin: reply.url.shortPath)].compactMap { $0 }
            return answer
        }
        guard let r = info else { return received }
        // The probe covers several vendors, so the vendor prefix comes from the reply itself.
        let label = r.modelName.map { m in r.vendorName.map { "\($0) \(m)" } ?? m }
        return received + [DeviceEnrichment(mac: nil, manufacturer: r.vendorName, inferredOS: label.map { l in r.firmwareVersion.map { "\(l) (\($0))" } ?? l },
                                            openPorts: [], source: .jnapHnapDiscovery, facts: facts(jnap: r))]
    }

    /// Every NBSTAT reply of one address as one enrichment, nil when nothing came. The first MAC leads and the others stay beside it.
    static func enrichment(netBIOS replies: [NetBIOSReply], ttl: UInt8? = nil, incomplete: String? = nil) -> DeviceEnrichment? {
        guard !replies.isEmpty || ttl != nil || incomplete != nil else { return nil }
        let joined = join(replies)
        var macs: [String] = []
        for mac in replies.compactMap(\.mac) where !macs.contains(mac) { macs.append(mac) }
        let values = [(DeviceFact.computerName, joined.computerName), ("Workgroup", joined.workgroup)] + joined.names.map { ("Names", $0.text) }
            + [("Received TTL", ttl.map(String.init)), (DeviceFact.incomplete, incomplete)]
        return DeviceEnrichment(mac: macs.first, manufacturer: macs.first.flatMap(OUIDatabase.shared.manufacturer(for:)), inferredOS: nil, openPorts: [], source: .netBIOS,
                                facts: facts(.netBIOS, values), otherMACs: Array(macs.dropFirst()))
    }

    static func computerName(_ replies: [NetBIOSReply]) -> String? { join(replies).computerName }

    private static func join(_ replies: [NetBIOSReply]) -> NetBIOSReply {
        var names: [NetBIOSName] = []
        for name in replies.flatMap(\.names) where !names.contains(name) { names.append(name) }
        return NetBIOSReply(mac: nil, names: names)
    }

    /// Replies as received, folded in the group of the protocol that asked.
    static func enrichment(unread texts: [String], _ source: EnrichmentSource) -> DeviceEnrichment {
        DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [], source: source, facts: facts(source, texts.map { ("Reply not decoded", $0) }))
    }

    /// The count of replies past the limit, for the group of `source`.
    private static func incomplete(_ text: String?, _ source: EnrichmentSource) -> [DeviceEnrichment] {
        text.map { [DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [], source: source, facts: facts(source, [(DeviceFact.incomplete, $0)]))] } ?? []
    }

    /// What a fetch got beside the values its own reader takes, under the port that answered. An answer nobody could read also gives its
    /// status and body. The path is the origin, so `merge` can tell it from the port's own answer.
    static func enrichment(reply: LANReply, wasRead: Bool) -> DeviceEnrichment {
        let port = reply.url.servicePort, path = reply.url.shortPath
        func fact(_ label: String, _ value: String?, _ part: DeviceFact.Part = .other, isDeviceLabel: Bool = false) -> DeviceFact? {
            DeviceFact(label: label, value: value, source: .portBanner, port: port, origin: path, part: part, isDeviceLabel: isDeviceLabel)
        }
        var facts = [fact(DeviceFact.incomplete, reply.incomplete.map { "\(path): \($0)" })]
        facts += reply.headers.map { fact($0.name, $0.value.isEmpty ? "(empty)" : $0.value, .header, isDeviceLabel: true) }
        if !wasRead {
            facts.insert(fact("Status \(path)", reply.statusLine ?? reply.status.map(String.init)), at: 0)
            facts.append(fact("Body \(path)", HTTPBannerParser.text(reply.data), .page))
        }
        // Whatever it said, the port took the connection.
        return DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [port], source: .portBanner, facts: facts.compactMap { $0 })
    }

    /// A description, and what came with it or instead of it. Empty when nothing answered.
    static func enrichments(description answer: (info: SSDPDescriptionInfo?, reply: LANReply?)?) -> [DeviceEnrichment] {
        guard let reply = answer?.reply else { return [] }
        let description = answer?.info.map {
            DeviceEnrichment(mac: nil, manufacturer: $0.manufacturer, inferredOS: nil, openPorts: [reply.url.servicePort], source: .ssdpDescription,
                             facts: facts(ssdp: $0, origin: origin(reply.url)))
        }
        return [description].compactMap { $0 } + [enrichment(reply: reply, wasRead: description != nil)]
    }

    static func facts(ubiquiti r: UbiquitiDiscoveryReply) -> [DeviceFact] { facts(.ubiquitiDiscovery, r.fields.map { ($0.label, $0.value) }) }

    static func facts(asus r: ASUSDiscoveryReply) -> [DeviceFact] { facts(.asusDiscovery, r.fields.map { ($0.label, $0.value) }) }

    static func facts(jnap r: JNAPHNAPInfo) -> [DeviceFact] {
        let isJSON = r.leaves.isDotted
        return facts(.jnapHnapDiscovery, r.leaves, [("Vendor", r.vendorName, isJSON ? "manufacturer" : "VendorName"), ("Model", r.modelName, isJSON ? "modelNumber" : "ModelName"),
                                                    ("Description", r.modelDescription, isJSON ? "description" : "ModelDescription"), ("Firmware", r.firmwareVersion, isJSON ? "firmwareVersion" : "FirmwareVersion")])
    }

    static func facts(googleWifi r: GoogleWifiStatusInfo) -> [DeviceFact] {
        facts(.googleWifiDiscovery, r.leaves, [("Hardware ID", r.hardwareId, "hardwareId"), ("Model ID", r.modelId, "modelId"), ("Software", r.softwareVersion, "softwareVersion")])
    }

    /// The values the app has a label for, then every other one under the device's own name. One that was shortened stays there whole.
    private static func facts(_ source: EnrichmentSource, _ leaves: Leaves, _ named: [(label: String, value: String?, field: String)]) -> [DeviceFact] {
        let known = named.compactMap { item in leaves.kept.first { $0.name == item.field && $0.value == item.value }?.path }
        return facts(source, named.map { ($0.label, $0.value) }) + leaves.kept.facts(source: source, known: Set(known), isDotted: leaves.isDotted)
            + facts(source, [(DeviceFact.incomplete, leaves.incomplete)])
    }

    /// The `UDN` of each root device described, without those of the devices inside it.
    static func rootUDNs(_ enrichments: [DeviceEnrichment]) -> [String] {
        let named = enrichments.flatMap(\.facts).filter { $0.source == .ssdpDescription && $0.appLabel == "UDN" }
        return named.filter { fact in fact.origin?.contains(/, device \d+$/) != true }.map(\.value)
    }

    /// Tells the descriptions of one device apart, also two on one port.
    static func origin(_ url: URL) -> String { "port \(url.servicePort) \(url.shortPath)" }

    /// The app's labels for the fields UPnP defines, in the order they are shown.
    private static let upnpLabels = [
        ("friendlyName", "Name"), ("manufacturer", "Manufacturer"), ("modelName", "Model"), ("modelNumber", "Model number"), ("modelDescription", "Description"),
        ("deviceType", "Device type"), ("serialNumber", "Serial"), ("UDN", "UDN"), ("UPC", "UPC"), ("manufacturerURL", "Manufacturer URL"), ("modelURL", "Model URL"),
        ("presentationURL", "Admin page")
    ]

    /// Every value of a description. An embedded device is a group of its own, so each name stays beside its own serial.
    static func facts(ssdp r: SSDPDescriptionInfo, origin: String? = nil) -> [DeviceFact] {
        let devices = r.devices.enumerated().flatMap { index, leaves -> [DeviceFact] in
            let origin = index == 0 ? origin : [origin, "device \(index + 1)"].compactMap { $0 }.joined(separator: ", ")
            let filled = leaves.filter { !$0.value.isEmpty }
            let named = upnpLabels.compactMap { field in filled.first { $0.name == field.0 }.map { (label: field.1, leaf: $0) } }
                + filled.filter { $0.name == "serviceType" }.map { (label: "Service", leaf: $0) }
            return facts(.ssdpDescription, named.map { ($0.label, $0.leaf.value) }, origin: origin)
                + leaves.facts(source: .ssdpDescription, origin: origin, known: Set(named.map(\.leaf.path)))
        }
        return devices + r.others.facts(source: .ssdpDescription, origin: origin) + facts(.ssdpDescription, [(DeviceFact.incomplete, r.leaves.incomplete)], origin: origin)
    }

    private static func facts(_ source: EnrichmentSource, _ values: [(String, String?)], origin: String? = nil) -> [DeviceFact] {
        values.compactMap { DeviceFact(label: $0.0, value: $0.1, source: source, origin: origin) }
    }

    /// Cancels every in-flight `enrich`/`enrichDescription`/`enrichGoogleWifi` task and clears
    /// the tracking set. Call whenever a fresh scan starts so a previous
    /// scan's still-running probes never bleed results into (or race) the
    /// new scan.
    func cancelAll() {
        for task in activeTasks.values { task.cancel() }
        activeTasks.removeAll()
        triggerAnswers.removeAll()
    }

    private func limitedUbiquitiProbe(ip: String) async -> UDPAnswers<UbiquitiDiscoveryReply> {
        await limiter.acquire()
        defer { Task { await limiter.release() } }
        return await ubiquitiProbe.probe(ip: ip, pacer: udpPacer, timeout: probeTimeout)
    }

    private func limitedASUSProbe(ip: String) async -> UDPAnswers<ASUSDiscoveryReply> {
        await limiter.acquire()
        defer { Task { await limiter.release() } }
        return await asusProbe.probe(ip: ip, pacer: udpPacer, timeout: probeTimeout)
    }

    private func limitedJNAPHNAPProbe(ip: String) async -> (info: JNAPHNAPInfo?, replies: [LANReply]) {
        await limiter.acquire()
        defer { Task { await limiter.release() } }
        return await jnapHnapProbe.probe(ip: ip, timeout: jnapHnapAttemptTimeout)
    }

    private func limitedGoogleWifiProbe(ip: String) async -> (info: GoogleWifiStatusInfo?, reply: LANReply?) {
        await limiter.acquire()
        defer { Task { await limiter.release() } }
        return await googleWifiProbe.probe(ip: ip, timeout: googleWifiTimeout)
    }

    private func limitedNetBIOSProbe(ip: String) async -> UDPAnswers<NetBIOSReply> {
        await limiter.acquire()
        defer { Task { await limiter.release() } }
        return await netBIOSProbe.probe(ip: ip, pacer: udpPacer, timeout: probeTimeout)
    }

    private func limitedTTLProbe(ip: String) async -> (ttl: UInt8?, answers: UDPAnswers<NetBIOSReply>) {
        await limiter.acquire()
        defer { Task { await limiter.release() } }
        return await ttlProbe.probe(ip: ip, pacer: udpPacer, timeout: probeTimeout)
    }

    private func limitedSSDPFetch(locationURL: URL?) async -> (info: SSDPDescriptionInfo?, reply: LANReply?)? {
        // Guarded here (rather than at the `async let` call site with an
        // Optional.map closure) because `async let`'s initializer must be a
        // direct async call expression; wrapping it in a synchronous
        // closure ("locationURL.map { limitedSSDPFetch(...) }") does not
        // type-check ("async call in a function that does not support
        // concurrency"), since Optional.map's closure parameter isn't async.
        guard let locationURL else { return nil }
        await limiter.acquire()
        defer { Task { await limiter.release() } }
        return await ssdpFetcher.fetch(locationURL: locationURL, timeout: fetchTimeout)
    }

    private func limitedPortScan(ip: String, cameraHint: Bool) async -> PortScanResult {
        await limiter.acquire()
        defer { Task { await limiter.release() } }
        return await withCheckedContinuation { continuation in
            PortScanner().scan(ip: ip, ports: PortScanner.ports(cameraHint: cameraHint), timeout: portScanTimeout) {
                continuation.resume(returning: $0)
            }
        }
    }
}
