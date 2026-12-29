import Foundation

public enum CurlFormatter {
    private static let droppedHeaders: Set<String> = ["content-length", "connection", "transfer-encoding"]

    /// A command that repeats the request, values verbatim; nil without a request.
    public static func command(for record: HTTPExchangeRecord) -> String? {
        guard let request = record.request, let method = request.method, let url = record.url else { return nil }
        return command(method: method, url: url, headers: request.headers, body: request.body, bodyLength: request.bodyLength)
    }

    /// `bodyLength` is the true length, also when `body` was cut or is missing. Nil when the method or the URL is not safe in a command.
    public static func command(method: String, url: String, headers all: [HTTPHeaderField], body: Data?, bodyLength: Int) -> String? {
        guard isSafe(method), isSafe(url) else { return nil }
        var parts = ["curl -X \(shellWord(method)) \(quoted(url))"]
        var comments: [String] = []

        // A name that starts with "@" would make curl read a file, so only real header names pass.
        let headers = all.filter {
            let name = $0.name.lowercased()
            // curl makes Host from the URL, so it is only left out when that gives the same one.
            return name == "host" ? !isHost($0.value, of: url) : !droppedHeaders.contains(name)
        }
        let usable = headers.filter { !$0.name.isEmpty && $0.name.utf8.allSatisfy(HTTP1Syntax.isTokenByte) && isSafe($0.value) }
        // curl sends an empty header only when it ends in a semicolon.
        parts += usable.map { "-H " + quoted($0.value.isEmpty ? "\($0.name);" : "\($0.name): \($0.value)") }
        if all.contains(where: { $0.name.lowercased() == "accept-encoding" }) { parts.append("--compressed") }
        // curl reads brackets and braces in a URL as ranges, and waits for a body after a plain -X HEAD.
        if url.contains(where: { "[]{}".contains($0) }) { parts.append("--globoff") }
        if method.uppercased() == "HEAD" { parts.append("--head") }

        if bodyLength > 0 {
            if let body, let text = HTTP1Syntax.exactUTF8(body), !text.isEmpty, isSafe(text) {
                parts.append("--data-raw \(quoted(text))")
                if body.count < bodyLength { comments.append("# body cut: first \(body.count) of \(bodyLength) bytes") }
            } else {
                parts.append("--data-binary @body.bin")
                comments.append("# body.bin: \(bodyLength) bytes, not included; export the exchange for the bytes")
            }
        }
        let leftOut = headers.count - usable.count
        if leftOut > 0 { comments.append("# \(leftOut) header\(leftOut == 1 ? "" : "s") left out: not valid in a command") }
        return ([parts.joined(separator: " ")] + comments).joined(separator: "\n")
    }

    private static func isHost(_ value: String, of url: String) -> Bool {
        guard let start = url.range(of: "://")?.upperBound else { return false }
        let authority = url[start...].prefix { !"/?#".contains($0) }.lowercased()
        let defaultPort = url.lowercased().hasPrefix("http://") ? ":80" : ":443"
        return [authority, authority + defaultPort].contains(value.lowercased())
    }

    /// A method may hold characters a shell acts on, such as "|" and "`", so anything but a plain word is quoted.
    private static func shellWord(_ text: String) -> String {
        text.utf8.allSatisfy { (65...90).contains($0) || (97...122).contains($0) } ? text : quoted(text)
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
