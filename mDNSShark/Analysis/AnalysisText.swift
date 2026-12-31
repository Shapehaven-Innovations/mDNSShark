// mDNSShark/Analysis/AnalysisText.swift
import Foundation

/// Texts of the Analysis page.
enum AnalysisText {
    /// For example "25 min 0 s".
    static func duration(_ seconds: TimeInterval) -> String {
        let total = Int(max(0, seconds)), hours = total / 3600, minutes = total % 3600 / 60
        if hours > 0 { return "\(hours) h \(minutes) min" }
        return minutes > 0 ? "\(minutes) min \(total % 60) s" : "\(total) s"
    }

    /// For example "18 ms" or "1.24 s".
    static func answerTime(_ seconds: TimeInterval) -> String {
        if seconds < 0.001 { return "under 1 ms" }
        let milliseconds = Int((seconds * 1000).rounded())
        return milliseconds < 1000 ? "\(milliseconds) ms" : String(format: "%.2f s", seconds)
    }

    static func count(_ number: Int, _ noun: String, plural: String? = nil) -> String {
        "\(number.formatted()) \(number == 1 ? noun : plural ?? noun + "s")"
    }

    /// The dot between two values is read as a pause, not aloud.
    static func spoken(_ parts: String...) -> String { parts.joined(separator: ", ").replacingOccurrences(of: " · ", with: ", ") }

    static func port(_ port: Int) -> String { portNames[port].map { "\(port) \($0)" } ?? "\(port)" }

    /// Sites when the capture named any on this port, otherwise the addresses.
    static func portDetail(_ port: AnalysisViewModel.PortTotal, sites: Int) -> String {
        let who = sites > 0 ? count(sites, "site") : count(port.addresses.count, "address", plural: "addresses")
        return "\(who) · \(SiteRowModel.size(port.bytes))"
    }

    static func serverDetail(_ server: DNSTimings.Server) -> String {
        let answer = server.median.map { "\(answerTime($0)) median" } ?? "no answer"
        return "\(count(server.queries, "query", plural: "queries")) · \(answer)"
    }

    static func failureDetail(_ failure: DNSTimings.Failure) -> String { "\(failure.code) · \(count(failure.count, "time"))" }

    /// The time of day is when the query was sent.
    static func lookupDetail(_ lookup: DNSTimings.Lookup) -> String {
        [lookup.type, answerTime(lookup.seconds), SiteRowModel.time(lookup.at)].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    static func roundTripDetail(_ site: SiteEntry, median: TimeInterval) -> String {
        "\(answerTime(median)) median · \(count(site.measuredConnections ?? 0, "connection"))"
    }

    static func failureDetail(_ failure: ConnectionStats.Failure) -> String { "\(failureName(failure.kind)) · \(count(failure.count, "time"))" }

    private static func failureName(_ kind: ConnectionEvent.Kind) -> String {
        switch kind {
        case .refused: return "Refused"
        case .reset: return "Reset by server"
        case .noAnswer: return "No answer"
        case .opened, .finished: return ""
        }
    }

    /// For example "14 kB of 310 kB sent".
    static func retransmitted(_ stats: ConnectionStats) -> String {
        "\(SiteRowModel.size(stats.bytesRetransmitted)) of \(SiteRowModel.size(stats.bytesSent)) sent"
    }

    /// Usual services of the ports a phone contacts; the port number alone does not prove the service.
    private static let portNames = [
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 143: "IMAP", 443: "HTTPS",
        445: "SMB", 465: "SMTPS", 500: "IKE", 554: "RTSP", 587: "SMTP submission", 631: "IPP", 853: "DNS over TLS", 993: "IMAPS", 995: "POP3S",
        1883: "MQTT", 1900: "SSDP", 3389: "RDP", 3478: "STUN", 4500: "IPsec NAT-T", 5060: "SIP", 5223: "Apple push", 5353: "mDNS",
        5900: "VNC", 8883: "MQTT over TLS"
    ]
}
