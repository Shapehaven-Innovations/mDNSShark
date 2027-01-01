// mDNSShark/Shared/SharedSettings.swift
// Add to both mDNSShark and PacketTunnel targets via Xcode Target Membership.
import Foundation
import os.log

enum SharedSettings {
    static let suiteName = "group.beta.mDNSShark"
    static let suite: UserDefaults = {
        if let s = UserDefaults(suiteName: suiteName) { return s }
        os_log(.fault, "SharedSettings: App Group '%{public}@' unavailable - TLS inspection disabled", suiteName)
        return .standard
    }()

    private static let dropCountLock = NSLock()

    static var tlsInspectionEnabled: Bool {
        get { suite.bool(forKey: "tlsInspectionEnabled") }
        set { suite.set(newValue, forKey: "tlsInspectionEnabled") }
    }

    // Subscription expiry mirrored by PurchaseManager (main app process) from StoreKit.
    // The PacketTunnel extension has no StoreKit access of its own, so it reads this.
    static var tlsSubscriptionExpiry: Date? {
        get { suite.object(forKey: "tlsSubscriptionExpiry") as? Date }
        set { suite.set(newValue, forKey: "tlsSubscriptionExpiry") }
    }

    // Recomputed on every read so the extension enforces expiry without waiting
    // for the main app to republish.
    static var tlsAccessGranted: Bool {
        guard let expiry = tlsSubscriptionExpiry else { return false }
        return expiry > Date()
    }

    // Apple's own account-scoped answer to "has this Apple ID ever obtained
    // this app before" (AppTransaction.appTransactionID), cached so
    // PurchaseManager.reconcileOwnership() can tell a genuine relaunch under
    // the same account apart from a restored backup, a fresh install that
    // inherited leftover App Group state, or a switch to a different Apple
    // ID - none of which this App Group UserDefaults suite is scoped to on
    // its own. A mismatch means tlsSubscriptionExpiry on disk belongs to a
    // different account and must not be trusted.
    static var ownerAppTransactionID: String? {
        get { suite.string(forKey: "ownerAppTransactionID") }
        set { suite.set(newValue, forKey: "ownerAppTransactionID") }
    }

    /// Domains that always fail TLS Inspection by design, so they're bypassed by default until the user sets their own list.
    /// Private Relay egress rejects inspecting proxies (-9830), and gateway.icloud.com pins its certificate (-9825).
    static let defaultTLSBypassDomains: [String] = ["mask.icloud.com", "mask-h2.icloud.com", "gateway.icloud.com"]

    private static let bypassLock = NSLock()
    private static var bypassCache: (data: Data, hosts: [String])?

    static var tlsBypassList: [String] {
        get {
            guard let data = suite.data(forKey: "tlsBypassList") else { return Self.defaultTLSBypassDomains }
            // The tunnel asks for every QUIC packet, so the list is only read again when it changed.
            bypassLock.lock()
            defer { bypassLock.unlock() }
            if let bypassCache, bypassCache.data == data { return bypassCache.hosts }
            guard let list = try? JSONDecoder().decode([String].self, from: data)
            else { return Self.defaultTLSBypassDomains }
            // Entries saved before addresses were cleaned on Add may hold a whole URL, which never matches a host.
            var seen = Set<String>()
            let hosts = list.map { bypassHost(from: $0) ?? $0 }.filter { seen.insert($0).inserted }
            bypassCache = (data, hosts)
            return hosts
        }
        set {
            suite.set(try? JSONEncoder().encode(newValue), forKey: "tlsBypassList")
        }
    }

    /// The bare host the tunnel compares, taken from a typed domain or a pasted address. Nil when there is no full host name in it.
    static func bypassHost(from text: String) -> String? {
        var text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if let scheme = text.range(of: "://") { text = String(text[scheme.upperBound...]) }
        text = String(text.prefix { !"/?#".contains($0) })
        if let user = text.lastIndex(of: "@") { text = String(text[text.index(after: user)...]) }
        // A listed domain covers its subdomains, so a wildcard adds nothing.
        if text.hasPrefix("*.") { text.removeFirst(2) }
        guard var host = URL(string: "https://" + text)?.host(percentEncoded: true)?.lowercased() else { return nil }
        if host.hasSuffix(".") { host.removeLast() }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        let allowed = Set("abcdefghijklmnopqrstuvwxyz0123456789-_")
        guard labels.count > 1, labels.allSatisfy({ !$0.isEmpty && $0.allSatisfy(allowed.contains) }) else { return nil }
        return host
    }

    /// Records paired requests and responses to exchanges.log; off keeps only the decrypted request entries. Read once at tunnel start.
    static var exchangeRecordingEnabled: Bool {
        get { suite.object(forKey: "exchangeRecordingEnabled") as? Bool ?? true }
        set { suite.set(newValue, forKey: "exchangeRecordingEnabled") }
    }

    /// Off until the extension's memory use with bodies on has been measured on a phone.
    static var exchangeResponseBodies: Bool {
        get { suite.bool(forKey: "exchangeResponseBodies") }
        set { suite.set(newValue, forKey: "exchangeResponseBodies") }
    }

    static var dnsPrimary: String {
        get { suite.string(forKey: "dnsPrimary") ?? "8.8.8.8" }
        set { suite.set(newValue, forKey: "dnsPrimary") }
    }

    static var dnsSecondary: String {
        get { suite.string(forKey: "dnsSecondary") ?? "8.8.4.4" }
        set { suite.set(newValue, forKey: "dnsSecondary") }
    }

    /// IPv4 only: the tunnel has no IPv6 settings or routes and PacketForwarder drops non-IPv4.
    static func isUsableDNSServer(_ text: String) -> Bool {
        var v4 = in_addr()
        return inet_pton(AF_INET, text.trimmingCharacters(in: .whitespacesAndNewlines), &v4) == 1
    }

    /// Resolvers handed to the tunnel: trimmed, deduped, valid IPv4 literals only, falling back to
    /// Google DNS when nothing usable is saved so a typo can't stop the tunnel from starting.
    static var dnsServers: [String] {
        var seen = Set<String>()
        let valid = [dnsPrimary, dnsSecondary]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { isUsableDNSServer($0) && seen.insert($0).inserted }
        return valid.isEmpty ? ["8.8.8.8", "8.8.4.4"] : valid
    }

    // Default: all protocols enabled (empty data → all on)
    static var captureFilterProtocols: Set<String> {
        get {
            guard let data = suite.data(forKey: "captureFilterProtocols"),
                  let list = try? JSONDecoder().decode([String].self, from: data)
            else { return allProtocols }
            return Set(list)
        }
        set {
            suite.set(try? JSONEncoder().encode(Array(newValue)), forKey: "captureFilterProtocols")
        }
    }

    static let allProtocols: Set<String> = ["DNS", "mDNS", "HTTPS", "HTTP", "TCP", "UDP", "ICMP"]

    /// With every protocol on, packets of protocols without a switch, such as ESP, are recorded too.
    static func records(_ protocolName: String, filter: Set<String>) -> Bool {
        filter.isSuperset(of: allProtocols) || filter.contains(protocolName)
    }

    /// Last status of the extension's mDNS multicast listener, written at tunnel start and on failure, read by the Packets empty state and Settings.
    static var mdnsListenerStatus: String {
        get { suite.string(forKey: "mdnsListenerStatus") ?? "" }
        set { suite.set(newValue, forKey: "mdnsListenerStatus") }
    }

    /// When on, the tunnel adds included routes for the Wi-Fi subnet and the router, and `excludeLocalNetworks` flips off.
    static var includeAllNetworksInCapture: Bool {
        get { suite.bool(forKey: "includeAllNetworksInCapture") }
        set { suite.set(newValue, forKey: "includeAllNetworksInCapture") }
    }

    static var tlsInterceptorLastError: String {
        get { suite.string(forKey: "tlsInterceptorLastError") ?? "" }
        set { suite.set(newValue, forKey: "tlsInterceptorLastError") }
    }

    /// True when a raw TLSInterceptor drop reason describes a benign,
    /// expected condition (nothing was listening on the real destination)
    /// rather than something worth surfacing to the user (a certificate/
    /// identity failure, an unexpected mid-session reset, or a genuine
    /// internal bridge problem). The full raw string is still always kept
    /// here for Settings; this only decides whether ContentView's Topology
    /// banner also shows it. Real example that motivated this: "Upstream to
    /// 192.168.8.243:443 ... never became ready within 10s (...
    /// POSIXErrorCode(rawValue: 61): Connection refused ...)" fires simply
    /// because that host isn't running an HTTPS server on 443, a normal,
    /// constant background condition on any LAN scan, not a security
    /// finding.
    ///
    /// Excludes any reason mentioning the loopback bridge (127.0.0.1): a
    /// refusal there means our own local listener broke, which is a real
    /// internal bug and can carry the same "Connection refused" text as the
    /// benign upstream-refusal case.
    static func isBenignTLSDropReason(_ reason: String) -> Bool {
        guard !reason.isEmpty else { return true }
        let refused = reason.contains("Connection refused")
            || reason.contains("POSIXErrorCode(rawValue: 61)")
            || reason.contains("errno=61")
        guard refused else { return false }
        return !reason.contains("127.0.0.1")
    }

    /// Plain-language banner text for a raw drop reason, or nil when nothing should be shown.
    /// The raw string stays in `tlsInterceptorLastError` for Settings.
    static func userFacingTLSDropMessage(_ reason: String) -> String? {
        if isBenignTLSDropReason(reason) { return nil }
        // A session that ended cleanly with no response is not a failure.
        if reason.contains("error=none") && reason.contains("respondedWithData=false") { return nil }
        if reason.contains("-9825") || reason.localizedCaseInsensitiveContains("bad certificate") {
            let host = tlsDropHost(reason) ?? "This server"
            return "\(host) rejects inspection (certificate pinned)."
        }
        // Written for people already, unlike the other reasons without a host.
        if reason.hasPrefix("TLS inspection is off") { return reason }
        return "Could not read \(tlsDropHost(reason) ?? "a secure connection")"
    }

    /// Host after "TLS for " or "TLS to " in a drop reason, with any port stripped.
    private static func tlsDropHost(_ reason: String) -> String? {
        let marks = ["(sni ", "TLS for ", "TLS to ", "Leaf certificate for ", "returned nil for "]
        guard let range = marks.lazy.compactMap({ reason.range(of: $0) }).first else { return nil }
        let host = reason[range.upperBound...].prefix { !$0.isWhitespace && $0 != ":" && $0 != ")" }
        return host.isEmpty ? nil : String(host)
    }

    static var tlsInterceptorDropCount: Int {
        get { suite.integer(forKey: "tlsInterceptorDropCount") }
        set { suite.set(newValue, forKey: "tlsInterceptorDropCount") }
    }

    static func incrementDropCount() {
        dropCountLock.lock()
        suite.set(suite.integer(forKey: "tlsInterceptorDropCount") + 1, forKey: "tlsInterceptorDropCount")
        dropCountLock.unlock()
    }
}
