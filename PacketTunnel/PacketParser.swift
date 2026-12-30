// PacketTunnel/PacketParser.swift
// Shared into the mDNSShark target (pbxproj exception set) so PacketParserTests can reach it.
import Foundation

/// Pure summary of one raw IPv4 or IPv6 packet into a PacketModel; the caller supplies the frame number.
enum PacketParser {
    static func parse(_ data: Data, frameNumber: Int, timestamp: Date = Date(),
                      direction: PacketDirection, isReconstructed: Bool,
                      captureSource: PacketModel.CaptureSource = .tunnel) -> PacketModel {
        let hex   = hexDump(data)
        let bytes = [UInt8](data)

        let layout = PacketLayout(bytes)
        let header: (src: String, dst: String, ipProto: UInt8, payload: [UInt8])? = layout.map {
            let body = Array(bytes[$0.transportStart..<$0.end])
            return $0.version == 4
                ? ("\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])", "\(bytes[16]).\(bytes[17]).\(bytes[18]).\(bytes[19])", $0.ipProtocol, body)
                : (ipv6String(bytes[8..<24]), ipv6String(bytes[24..<40]), $0.ipProtocol, body)
        }

        guard let (src, dst, ipProto, payload) = header else {
            return PacketModel(frameNumber: frameNumber, timestamp: timestamp,
                               sourceIP: "0.0.0.0", destinationIP: "0.0.0.0",
                               protocolName: "Other", length: data.count, info: "Non-IP", hexDump: hex,
                               direction: direction, isReconstructed: isReconstructed, captureSource: captureSource)
        }

        var proto = "Other"; var sPort: Int?; var dPort: Int?; var info = ""
        var payloadText: String? = nil

        let content = layout?.payload(bytes)
        switch ipProto {
        // Ports are only in the first fragment.
        case 6 where layout?.isLaterFragment == true: proto = "TCP"; info = "Later fragment"
        case 17 where layout?.isLaterFragment == true: proto = "UDP"; info = "Later fragment"
        case 6:
            if payload.count >= 14 {
                sPort = Int(payload[0]) << 8 | Int(payload[1])
                dPort = Int(payload[2]) << 8 | Int(payload[3])
                info  = decodeTCPFlags(payload[13]) + (content.flatMap(PayloadContent.label(tcp:)).map { " " + $0 } ?? "")
                proto = dPort == 443 || sPort == 443 ? "HTTPS"
                      : dPort == 80  || sPort == 80  ? "HTTP" : "TCP"
                if proto == "HTTP" {
                    let tcpHeaderLen = Int((payload[12] >> 4)) * 4
                    if payload.count > tcpHeaderLen {
                        let httpBytes = Array(payload.dropFirst(tcpHeaderLen))
                        let text = String(bytes: httpBytes, encoding: .utf8)
                        if let t = text, !t.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            payloadText = t
                        }
                    }
                }
            } else { proto = "TCP" }
        case 17:
            if payload.count >= 4 {
                sPort = Int(payload[0]) << 8 | Int(payload[1])
                dPort = Int(payload[2]) << 8 | Int(payload[3])
                if dPort == 53 || sPort == 53 {
                    proto = "DNS"; info = DNSMessage(Array(payload.dropFirst(8)))?.summary ?? "DNS packet"
                } else if dPort == 5353 || sPort == 5353 {
                    proto = "mDNS"
                    let message = DNSMessage(Array(payload.dropFirst(8)))
                    info = message.flatMap { $0.question == nil && $0.answers.isEmpty ? nil : $0.summary } ?? "Multicast DNS"
                } else {
                    proto = "UDP"
                    info = (content.flatMap(PayloadContent.label(udp:)).map { $0 + ", " } ?? "") + "UDP \(sPort ?? 0) → \(dPort ?? 0)"
                }
            } else { proto = "UDP" }
        case 1:
            proto = "ICMP"
            if !payload.isEmpty { info = decodeICMP(payload[0]) }
        case 58:
            proto = "ICMP"
            if !payload.isEmpty { info = "ICMPv6 Type \(payload[0])" }
        default:
            proto = "IP(\(ipProto))"
        }

        if isReconstructed && !info.contains("[reconstructed]") {
            info = info.isEmpty ? "[reconstructed]" : "\(info) [reconstructed]"
        }

        return PacketModel(
            frameNumber: frameNumber, timestamp: timestamp,
            sourceIP: src, destinationIP: dst,
            sourcePort: sPort, destinationPort: dPort,
            protocolName: proto, length: data.count,
            info: info.isEmpty ? "\(proto) packet" : info,
            hexDump: hex, payloadText: payloadText,
            direction: direction, isReconstructed: isReconstructed, captureSource: captureSource
        )
    }

    /// Space-separated hex. Written byte by byte, because a format string per byte made logging slower than a download.
    static func hexText(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        let digits: StaticString = "0123456789abcdef"
        return String(unsafeUninitializedCapacity: data.count * 3 - 1) { out in
            var end = 0
            for byte in data {
                if end > 0 { out[end] = 0x20; end += 1 }
                out[end] = digits.utf8Start[Int(byte >> 4)]
                out[end + 1] = digits.utf8Start[Int(byte & 0x0F)]
                end += 2
            }
            return end
        }
    }

    /// The dump costs three characters per byte, so only the first 4 KB are kept; the pcap still has the whole frame.
    static let hexDumpLimit = 4096

    /// Space-separated hex bytes, with a last line counting any bytes past the limit.
    static func hexDump(_ data: Data) -> String {
        let hex = hexText(data.prefix(hexDumpLimit))
        let rest = data.count - hexDumpLimit
        guard rest > 0 else { return hex }
        return hex + "\n… \(rest.formatted(.number.locale(Locale(identifier: "en_US")))) more bytes"
    }

    // MARK: - Private

    static func ipv6String(_ slice: ArraySlice<UInt8>) -> String {
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { $0.copyBytes(from: slice) }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &addr, &buf, socklen_t(buf.count))
        return String(cString: buf)
    }

    private static func decodeTCPFlags(_ f: UInt8) -> String {
        var p: [String] = []
        if f & 0x01 != 0 { p.append("FIN") }
        if f & 0x02 != 0 { p.append("SYN") }
        if f & 0x04 != 0 { p.append("RST") }
        if f & 0x08 != 0 { p.append("PSH") }
        if f & 0x10 != 0 { p.append("ACK") }
        if f & 0x20 != 0 { p.append("URG") }
        return p.isEmpty ? "TCP" : "[" + p.joined(separator: ", ") + "]"
    }

    private static func decodeICMP(_ type: UInt8) -> String {
        switch type {
        case 0:  return "Echo Reply"
        case 8:  return "Echo Request (ping)"
        case 3:  return "Destination Unreachable"
        case 11: return "Time Exceeded"
        default: return "ICMP Type \(type)"
        }
    }
}
