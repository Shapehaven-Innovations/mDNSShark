// mDNSShark/Requests/RequestTargetPolicy.swift
import Foundation

/// Decides where a user-written request may go: HTTPS anywhere, plain HTTP only on the local network, never to payment equipment.
enum RequestTargetPolicy {
    enum HostClass: Equatable { case lanAddress, localName, publicName, invalid }
    enum Verdict: Equatable { case allowed(HostClass), plainHTTPToPublicHost, paymentOrRoadside, invalidURL, unsupportedScheme }

    /// One parse shared by the checks, the request and the certificate approvals, so they cannot disagree about the host.
    struct Target: Equatable {
        let url: URL
        let scheme: String
        /// Canonical spelling, see `canonicalHost`.
        let host: String
        let port: Int
    }

    static func hostClass(_ host: String) -> HostClass {
        guard let host = canonicalHost(host) else { return .invalid }
        if numericAddress(host) != nil { return SSDPDescriptionFetcher.isLANLocalAddress(host) ? .lanAddress : .publicName }
        return host.hasSuffix(".local") || !host.contains(".") ? .localName : .publicName
    }

    /// Certificates may be approved by hand only for hosts on the local network.
    static func isLocal(_ host: String) -> Bool {
        switch hostClass(host) {
        case .lanAddress, .localName: return true
        case .publicName, .invalid: return false
        }
    }

    static func target(urlString: String) -> Target? {
        URL(string: urlString.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap(target(url:))
    }

    static func target(url: URL) -> Target? {
        let url = url.absoluteURL
        guard let scheme = url.scheme?.lowercased(), let host = url.host.flatMap(canonicalHost) else { return nil }
        let port = url.port ?? (scheme == "https" ? 443 : 80)
        guard (1...65_535).contains(port) else { return nil }
        return Target(url: url, scheme: scheme, host: host, port: port)
    }

    static func verdict(urlString: String, blockedAddresses: Set<String>) -> Verdict {
        guard let target = target(urlString: urlString) else {
            let scheme = URL(string: urlString.trimmingCharacters(in: .whitespacesAndNewlines))?.scheme?.lowercased()
            return scheme == nil || scheme == "http" || scheme == "https" ? .invalidURL : .unsupportedScheme
        }
        if blockedAddresses.contains(where: { canonicalHost($0) == target.host }) { return .paymentOrRoadside }
        switch target.scheme {
        case "https": return .allowed(hostClass(target.host))
        case "http": return isLocal(target.host) ? .allowed(hostClass(target.host)) : .plainHTTPToPublicHost
        default: return .unsupportedScheme
        }
    }

    static func message(for verdict: Verdict) -> String? {
        switch verdict {
        case .allowed: return nil
        case .plainHTTPToPublicHost:
            return "Plain HTTP to a public host is not allowed by iOS. Use https:// or an address on your network."
        case .paymentOrRoadside:
            return "This address belongs to payment or roadside equipment, which mDNSShark never sends to."
        case .invalidURL: return "This is not a complete URL. Example: https://192.168.1.1/status"
        case .unsupportedScheme: return "Only http:// and https:// URLs can be sent."
        }
    }

    // MARK: host spelling

    /// Lowercase, without brackets, zone or final dot, and with every numeric spelling reduced to one address. Nil when not a host.
    static func canonicalHost(_ host: String) -> String? {
        var host = host.lowercased()
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        if host.contains(":"), let zone = host.firstIndex(of: "%") { host = String(host[..<zone]) }
        if host.hasSuffix(".") { host.removeLast() }
        // Checked before the C call below, which would stop reading at a NUL byte.
        guard !host.isEmpty, host.utf8.count <= 253, host.utf8.allSatisfy(isHostByte) else { return nil }
        if let address = numericAddress(host) { return address }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !host.contains(":"), let last = labels.last, labels.allSatisfy({ !$0.isEmpty }), !looksNumeric(last) else { return nil }
        return host
    }

    private static func isHostByte(_ byte: UInt8) -> Bool {
        switch byte {
        case 0x30...0x39, 0x61...0x7A, 0x2D, 0x2E, 0x3A, 0x5F: return true
        default: return false
        }
    }

    /// A name cannot end in a number, so such a host is a malformed address.
    private static func looksNumeric(_ label: Substring) -> Bool {
        label.allSatisfy(\.isNumber) || (label.hasPrefix("0x") && label.dropFirst(2).allSatisfy(\.isHexDigit))
    }

    /// Asks the system resolver's own parser, without DNS, so short, decimal, octal and hex forms come out as the address they reach.
    private static func numericAddress(_ host: String) -> String? {
        var hints = addrinfo()
        hints.ai_flags = AI_NUMERICHOST
        var list: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &list) == 0, let list else { return nil }
        defer { freeaddrinfo(list) }
        guard let address = list.pointee.ai_addr else { return nil }
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            let value = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            // "010.0.0.1" is 10.0.0.1 to one system parser and 8.0.0.1 to the other, so a host they disagree on is no address.
            var other = in_addr()
            guard inet_aton(host, &other) != 0, other.s_addr == value.s_addr else { return nil }
            return text(AF_INET, value)
        case AF_INET6:
            let value = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
            let bytes = withUnsafeBytes(of: value) { Array($0) }
            // ::ffff:a.b.c.d reaches the IPv4 host a.b.c.d.
            if bytes[..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xFF, bytes[11] == 0xFF {
                return bytes[12...].map(String.init).joined(separator: ".")
            }
            return text(AF_INET6, value)
        default: return nil
        }
    }

    private static func text<T>(_ family: Int32, _ address: T) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return withUnsafePointer(to: address) { inet_ntop(family, $0, &buffer, socklen_t(buffer.count)) }.map { String(cString: $0) }
    }
}
