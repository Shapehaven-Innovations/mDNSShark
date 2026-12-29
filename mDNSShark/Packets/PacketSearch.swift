// mDNSShark/Packets/PacketSearch.swift
import Foundation
import HTTPExchange

/// The search field of the Packets tab: every word must match somewhere, without case.
enum PacketSearch {
    /// How much of a payload is searched.
    static let payloadLimit = 65_536

    static func packets(_ packets: [PacketModel], matching text: String) -> [PacketModel] {
        let query = SearchQuery(text)
        return query.terms.isEmpty ? packets : packets.filter { matches(query: query, packet: $0) }
    }

    static func exchanges(_ rows: [ExchangeStore.Row], matching text: String) -> [ExchangeStore.Row] {
        let query = SearchQuery(text)
        return query.terms.isEmpty ? rows : rows.filter { ExchangeSearch.matches(query, record: $0.record, indexText: $0.index) }
    }

    /// Addresses, ports, protocol, info and payload text; never the hex dump or the time.
    static func matches(query: SearchQuery, packet: PacketModel) -> Bool {
        let numbers = [packet.sourcePort, packet.destinationPort].compactMap { $0.map { Int($0) } }, ports = numbers.map(String.init)
        return query.terms.allSatisfy { term in
            switch term.field {
            case .port: return numbers.contains(where: term.matchesPort)
            case .host: return [packet.sourceIP, packet.destinationIP].contains(where: term.matchesHost)
            // These describe a request, which a packet is not.
            case .method, .status, .header: return false
            case nil:
                return ports.contains { $0.contains(term.text) }
                    || [packet.sourceIP, packet.destinationIP, packet.protocolName, packet.info].contains { holds($0, term.text) }
                    || packet.payloadText.map { holds($0.prefix(payloadLimit), term.text) } == true
            }
        }
    }

    private static func holds(_ text: some StringProtocol, _ term: String) -> Bool { text.range(of: term, options: .caseInsensitive) != nil }

    static func exchangeCaption(shown: Int, of total: Int, isSearching: Bool) -> String {
        if isSearching { return "\(shown) of \(total) match in address or headers" }
        return "\(total) \(total == 1 ? "request" : "requests")"
    }
}
