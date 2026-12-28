import Foundation

public enum CurlFormatter {
    private static let droppedHeaders: Set<String> = ["host", "content-length", "connection", "transfer-encoding"]

    /// A command that repeats the request, values verbatim; nil without a request.
    public static func command(for record: HTTPExchangeRecord) -> String? {
        guard let request = record.request, let method = request.method, let url = record.url, isSafe(method), isSafe(url) else { return nil }
        var parts = ["curl -X \(method) \(quoted(url))"]
        var comments: [String] = []

        // A name that starts with "@" would make curl read a file, so only real header names pass.
        let headers = request.headers.filter { !droppedHeaders.contains($0.name.lowercased()) }
        let usable = headers.filter { !$0.name.isEmpty && $0.name.utf8.allSatisfy(HTTP1Syntax.isTokenByte) && isSafe($0.value) }
        // curl sends an empty header only when it ends in a semicolon.
        parts += usable.map { "-H " + quoted($0.value.isEmpty ? "\($0.name);" : "\($0.name): \($0.value)") }
        if request.headerValue("Accept-Encoding") != nil { parts.append("--compressed") }
        // curl reads brackets and braces in a URL as ranges, and waits for a body after a plain -X HEAD.
        if url.contains(where: { "[]{}".contains($0) }) { parts.append("--globoff") }
        if method == "HEAD" { parts.append("--head") }

        if request.bodyLength > 0 {
            if let body = request.body, let text = HTTP1Syntax.exactUTF8(body), !text.isEmpty, isSafe(text) {
                parts.append("--data-raw \(quoted(text))")
                if body.count < request.bodyLength { comments.append("# body cut: first \(body.count) of \(request.bodyLength) bytes") }
            } else {
                parts.append("--data-binary @body.bin")
                comments.append("# body.bin: \(request.bodyLength) bytes, not included; export the exchange for the bytes")
            }
        }
        let leftOut = headers.count - usable.count
        if leftOut > 0 { comments.append("# \(leftOut) header\(leftOut == 1 ? "" : "s") left out: not valid in a command") }
        return ([parts.joined(separator: " ")] + comments).joined(separator: "\n")
    }

    private static func quoted(_ text: String) -> String {
        // By scalar: a quote followed by a combining mark is one Character and would slip past a string search.
        var result = String.UnicodeScalarView("'".unicodeScalars)
        for scalar in text.unicodeScalars {
            if scalar == "'" { result.append(contentsOf: #"'\''"#.unicodeScalars) } else { result.append(scalar) }
        }
        result.append("'")
        return String(result)
    }

    /// Control characters act on a terminal even inside quotes; tabs and line breaks do not.
    private static func isSafe(_ text: String) -> Bool {
        text.unicodeScalars.allSatisfy { $0.properties.generalCategory != .control || $0 == "\t" || $0 == "\n" || $0 == "\r" }
    }
}
