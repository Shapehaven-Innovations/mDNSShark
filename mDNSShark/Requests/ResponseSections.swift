// mDNSShark/Requests/ResponseSections.swift
import SwiftUI

/// The result of one send, as sections of the request form.
struct ResponseSections: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// Of the first section, to scroll to.
    let id: String
    @ObservedObject var model: RequestEditorModel
    let result: RequestEditorModel.Result
    @Binding var export: ExportState
    @State private var isFormatted = true

    private var response: ResponseRecord? { result.outcome.response }

    var body: some View {
        Section {
            if let sentAt = result.sentAt {
                DetailRow(label: "Sent", value: sentAt.formatted(date: .abbreviated, time: .standard))
            }
            // Only when the reply is not to the request as written above, for example after a redirect.
            if !result.withheld.isEmpty || result.request.url != model.url || result.request.method != model.method { answered }
            if let response { status(response) }
            if let error = result.outcome.error { failure(error) }
            if let redirect = model.redirect { follow(redirect) }
            if let response {
                headerList("Response headers", response.headers)
                headerList("Headers as sent", response.asSentHeaders, note: "As reported by iOS, which adds some of its own.")
                if let hash = response.serverCertificateSHA256 {
                    DisclosureGroup("Certificate") {
                        DetailRow(label: "SHA-256", value: hash, literal: true)
                        if model.isTrustedByUser {
                            DetailRow(label: "Trust", value: "Approved by you")
                            Button("Remove approval", role: .destructive) { model.removeApproval() }
                        }
                    }
                }
            }
        } header: {
            Text("Response")
        } footer: {
            if result.captureStopped { Text("Capture was stopped to send this request. Starting a new capture replaces the stopped one.") }
        }
        .id(id)
        if let body = result.body { bodySection(body) }
    }

    private var answered: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: "\(result.request.method) " + result.request.url.wrappingAsAddress(longerThan: dynamicTypeSize.isAccessibilitySize ? 8 : 24))
                .font(.system(.footnote, design: .monospaced))
                .accessibilityLabel(Text(verbatim: "Reply to \(result.request.method) \(result.request.url)"))
            if !result.withheld.isEmpty {
                Text(verbatim: "Not sent to the new host: " + result.withheld.joined(separator: ", ")).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    // MARK: Status

    private func status(_ response: ResponseRecord) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            AdaptiveRow {
                Text(verbatim: "\(response.status) \(HTTPStatusName.name(response.status))").font(.headline)
                    .foregroundStyle(Self.color(response.status)).frame(maxWidth: .infinity, alignment: .leading)
                Text(verbatim: [response.timing.total.map(Self.milliseconds), response.bodyLength.map(BodyPresentation.size)]
                    .compactMap { $0 }.joined(separator: " · "))
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            Text(verbatim: Self.details(response)).font(.footnote).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }

    static func color(_ status: Int) -> Color {
        switch status {
        case 200..<300: return AppColors.secureText
        case 500...: return AppColors.criticalText
        default: return AppColors.warningText
        }
    }

    static func milliseconds(_ seconds: TimeInterval) -> String {
        seconds < 10 ? "\(Int((seconds * 1000).rounded())) ms" : "\(seconds.formatted(.number.precision(.fractionLength(1)))) s"
    }

    /// The protocol and the parts of the time that happened; a reused address has no DNS part, for example.
    static func details(_ response: ResponseRecord) -> String {
        let timing = response.timing
        let parts: [(String, TimeInterval?)] = [("DNS", timing.dns), ("connect", timing.connect), ("TLS", timing.tls), ("first byte", timing.firstByte)]
        let version = response.httpVersion.map { ["h2": "HTTP/2", "h3": "HTTP/3"][$0] ?? $0.uppercased() }
        return ([version].compactMap { $0 } + parts.compactMap { name, time in time.map { "\(name) \(milliseconds($0))" } })
            .joined(separator: " · ")
    }

    // MARK: Errors, certificate, redirect

    static func text(for error: RequestSender.SendError) -> String {
        switch error {
        case .untrustedCertificate: return "iOS does not trust this server's certificate"
        case .transport(_, let text): return text
        case .bodyTooLarge: return "iOS refused the reply because it is too large"
        case .cancelled: return "Stopped before the reply was complete"
        }
    }

    @ViewBuilder private func failure(_ error: RequestSender.SendError) -> some View {
        if let certificate = model.untrustedCertificate {
            untrusted(certificate)
        } else {
            Label { Text(verbatim: Self.text(for: error)) } icon: { Image(systemName: "exclamationmark.triangle.fill") }
                .font(.subheadline.weight(.semibold)).foregroundStyle(AppColors.criticalText)
        }
    }

    @ViewBuilder private func untrusted(_ certificate: RequestEditorModel.UntrustedCertificate) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(certificate.approvedBefore == nil ? "Certificate not trusted by iOS" : "Certificate changed", systemImage: "exclamationmark.triangle.fill")
                .font(.subheadline.weight(.semibold)).foregroundStyle(AppColors.criticalText)
            Text(verbatim: Self.explanation(certificate)).font(.footnote).foregroundStyle(.secondary)
        }
        if let summary = certificate.summary { DetailRow(label: "Issued to", value: summary, literal: true) }
        if let hash = certificate.sha256 { DetailRow(label: "SHA-256", value: hash, literal: true) }
        if let before = certificate.approvedBefore { DetailRow(label: "Approved before", value: before, literal: true) }
        if certificate.canApprove { Button(RequestEditorModel.Action.trust.rawValue) { model.approveAndResend() } }
    }

    static func explanation(_ certificate: RequestEditorModel.UntrustedCertificate) -> String {
        let place = certificate.host.contains(":") ? "[\(certificate.host)]:\(certificate.port)" : "\(certificate.host):\(certificate.port)"
        if !certificate.canApprove { return "The request was not sent. The app can only trust a certificate by hand for a device on your network." }
        if certificate.approvedBefore != nil {
            return "\(place) shows a different certificate than the one you approved. This is normal after a reset or an update. "
                + "It can also mean that another device is answering. The request was not sent."
        }
        return "The request was not sent. This is normal for a router, camera or NAS that made its own certificate. "
            + "Your approval counts only for \(place) and only for this certificate."
    }

    private func follow(_ redirect: (draft: RequestDraft, dropped: [String])) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(verbatim: "Redirects to " + redirect.draft.url.wrappingAsAddress(longerThan: dynamicTypeSize.isAccessibilitySize ? 8 : 24))
                .font(.subheadline)
                .accessibilityLabel(Text(verbatim: "Redirects to \(redirect.draft.url)"))
            if !redirect.dropped.isEmpty {
                Text(verbatim: "Will not be sent to the new host: " + redirect.dropped.joined(separator: ", ")).font(.footnote).foregroundStyle(.secondary)
            }
            Button(RequestEditorModel.Action.followRedirect.rawValue) { model.followRedirect() }.buttonStyle(.borderless).frame(minHeight: 44)
        }
    }

    // MARK: Headers and body

    @ViewBuilder private func headerList(_ title: String, _ headers: [HeaderField], note: String? = nil) -> some View {
        if !headers.isEmpty {
            DisclosureGroup {
                if let note { Text(note).font(.footnote).foregroundStyle(.secondary) }
                ForEach(headers) { DetailRow(label: $0.name, value: $0.value, literal: true) }
            } label: {
                HStack {
                    Text(title)
                    Spacer()
                    Text(headers.count, format: .number).foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder private func bodySection(_ body: ResponseBody) -> some View {
        Section("Response body") {
            ForEach(body.notes, id: \.self) { Text(verbatim: $0).font(.footnote).foregroundStyle(.secondary) }
            if body.formattedPieces != nil { Toggle("Add line breaks", isOn: $isFormatted) }
            if let text = body.text {
                let pieces = isFormatted ? body.formattedPieces ?? body.pieces : body.pieces
                // One row for each piece, so the list draws only what is on screen.
                ForEach(Array(pieces.enumerated()), id: \.offset) { _, piece in
                    Text(verbatim: piece.wrappingWithoutHyphens(longerThan: 8)).font(.system(.caption, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .accessibilityLabel(Text(verbatim: piece))
                        .listRowSeparator(.hidden)
                }
                Button("Copy body", systemImage: "doc.on.doc") { UIPasteboard.general.string = text }
            } else if let hex = body.hex {
                ScrollView(.horizontal) { Text(verbatim: hex).font(.system(.caption, design: .monospaced)).fixedSize() }
            }
            if let data = response?.body {
                Button("Share body", systemImage: "square.and.arrow.up") {
                    export.share(kind: "response", ext: body.text == nil ? "bin" : body.formattedPieces == nil ? "txt" : "json") { data }
                }
            }
        }
    }
}

/// The usual names of status codes; iOS does not report the server's own.
enum HTTPStatusName {
    private static let names = [
        200: "OK", 201: "Created", 202: "Accepted", 204: "No Content", 206: "Partial Content",
        301: "Moved Permanently", 302: "Found", 303: "See Other", 304: "Not Modified", 307: "Temporary Redirect", 308: "Permanent Redirect",
        400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 406: "Not Acceptable",
        408: "Request Timeout", 409: "Conflict", 410: "Gone", 411: "Length Required", 413: "Content Too Large", 415: "Unsupported Media Type",
        422: "Unprocessable Content", 429: "Too Many Requests",
        500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout"
    ]

    static func name(_ status: Int) -> String { names[status] ?? "" }
}
