// mDNSShark/Requests/RequestRowModel.swift
import Foundation

/// The text of one request in the Requests lists.
struct RequestRowModel: Equatable {
    var method: String
    var title: String
    /// True for an address, which breaks at its separators; false for a name the user gave.
    var isAddress = true
    var detail: String

    init(request: RequestDraft) {
        method = request.method
        title = Self.short(request.url)
        detail = Self.contents(request)
        if let name = request.name { (title, isAddress, detail) = (name, false, title) }
    }

    init(entry: HistoryEntry, now: Date = Date(), calendar: Calendar = .current) {
        method = entry.request.method
        title = Self.short(entry.request.url)
        var parts: [String] = []
        if let response = entry.response {
            parts.append("\(response.status)")
            if entry.error == nil, let total = response.timing.total { parts.append(ResponseSections.milliseconds(total)) }
        }
        if let error = entry.error { parts.append(error) }
        parts.append(calendar.isDate(entry.sentAt, inSameDayAs: now) ? entry.sentAt.formatted(date: .omitted, time: .shortened)
                                                                     : entry.sentAt.formatted(date: .abbreviated, time: .shortened))
        detail = parts.joined(separator: " · ")
    }

    /// Without "https://", which nearly every row would start with; "http://" stays because it is the exception.
    static func short(_ url: String) -> String {
        url.lowercased().hasPrefix("https://") && url.count > 8 ? String(url.dropFirst(8)) : url
    }

    private static func contents(_ request: RequestDraft) -> String {
        let headers = request.headers.filter { $0.enabled && !$0.name.isEmpty }.count
        let parts = [request.body == nil ? nil : "Body", headers == 0 ? nil : "\(headers) header\(headers == 1 ? "" : "s")"].compactMap { $0 }
        return parts.isEmpty ? "No headers or body" : parts.joined(separator: ", ")
    }
}
