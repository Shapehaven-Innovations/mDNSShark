// mDNSShark/Requests/RequestDraft+Exchange.swift
import Foundation
import HTTPExchange

extension RequestDraft {
    /// Sent as captured, these would break the new request: iOS frames the body itself and decodes only what it asked for.
    private static let turnedOffHeaders: Set<String> = ["accept-encoding", "transfer-encoding"]

    static func importedHeader(_ name: String, _ value: String) -> HeaderField {
        HeaderField(name: name, value: value, enabled: !turnedOffHeaders.contains(name.lowercased()))
    }

    /// A captured request to edit, and a note when its body could not be taken over. Nil when the record has no request.
    static func captured(_ record: HTTPExchangeRecord) -> (draft: RequestDraft, note: String?)? {
        guard let request = record.request, let method = request.method, let url = record.url else { return nil }
        let body = text(of: request)
        let isBodyLost = body == nil && (request.bodyLength > 0 || !request.complete)
        // A body typed in place of a compressed one is plain text.
        let turnedOff = isBodyLost ? turnedOffHeaders.union(["content-encoding"]) : turnedOffHeaders
        let headers = request.headers.map { HeaderField(name: $0.name, value: $0.value, enabled: !turnedOff.contains($0.name.lowercased())) }
        var note: String?
        if !request.complete {
            note = "The capture did not record the whole request. Check the headers and the body before sending."
        } else if isBodyLost {
            note = "The body (\(BodyPresentation.size(request.bodyLength))) could not be taken from the capture. Add one, or send without it."
        }
        return (RequestDraft(method: method, url: url, headers: headers, body: body, origin: .capture(exchangeID: record.id)), note)
    }

    /// Only a whole body that is plain text, because the editor would change anything else.
    private static func text(of request: HTTPMessageRecord) -> String? {
        guard let body = request.body, !body.isEmpty, !request.bodyTruncated, request.complete,
              BodyDecoder.encodings(request.headerValue("Content-Encoding")).isEmpty,
              let text = BodyPresentation.text(body, isCut: false), Data(text.utf8) == body else { return nil }
        return text
    }
}
