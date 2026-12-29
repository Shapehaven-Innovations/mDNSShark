// mDNSShark/Requests/CurlCommand.swift
import Foundation
import HTTPExchange

/// Reads a cURL command into a request, and writes a request as one.
enum CurlCommand {
    struct Parsed: Equatable {
        var draft: RequestDraft
        /// What the command asked for and the request does not do, in order.
        var ignored: [String]

        var note: String? { ignored.isEmpty ? nil : "Not taken over: " + ignored.joined(separator: ", ") + "." }
    }

    static func isCommand(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).range(of: #"^([$%]\s+)?curl\s"#, options: .regularExpression) != nil
    }

    /// The same shape as "Copy as cURL" on a captured request; nil when the address or the method cannot be written safely.
    static func format(_ draft: RequestDraft) -> String? {
        guard let url = RequestTargetPolicy.target(urlString: draft.url)?.url.absoluteString else { return nil }
        let tags = HeaderPolicy.tags(for: draft.headers)
        let headers = draft.headers.filter { $0.enabled && !$0.name.isEmpty && tags[$0.id] != .setByIOS }
        let body = draft.body.map { Data($0.utf8) }
        return CurlFormatter.command(method: draft.method, url: url, headers: headers.map { HTTPHeaderField(name: $0.name, value: $0.value) },
                                     body: body, bodyLength: body?.count ?? 0)
    }

    /// Nil when the text is not one complete command with an address.
    static func parse(_ text: String) -> Parsed? {
        guard isCommand(text), var words = Self.words(text) else { return nil }
        if ["$", "%"].contains(words.first) { words.removeFirst() }
        var reader = Reader(words: words.dropFirst())
        guard reader.read() else { return nil }
        return reader.result
    }

    // MARK: Options

    private static let longNames: [Character: String] = [
        "X": "--request", "H": "--header", "d": "--data", "u": "--user", "b": "--cookie", "A": "--user-agent", "e": "--referer",
        "I": "--head", "G": "--get", "F": "--form", "T": "--upload-file"
    ]
    /// They change what a terminal shows, or what this app does anyway.
    private static let silent: Set<String> = [
        "-s", "-S", "-v", "-i", "-f", "-g", "-N", "-#", "--silent", "--show-error", "--verbose", "--include", "--fail", "--globoff",
        "--no-buffer", "--progress-bar", "--compressed"
    ]
    /// Options with a value that must not be read as the address.
    private static let withValue: Set<String> = [
        "-o", "-x", "-E", "-m", "-w", "-c", "-K", "-r", "-y", "-Y", "-z", "-C", "-D", "-P", "-Q", "-t", "-U",
        "--output", "--proxy", "--cert", "--key", "--cacert", "--capath", "--pass", "--max-time", "--connect-timeout", "--retry", "--retry-delay",
        "--retry-max-time", "--resolve", "--connect-to", "--write-out", "--cookie-jar", "--config", "--range", "--ciphers", "--tls-max",
        "--proxy-user", "--interface", "--dns-servers", "--limit-rate", "--max-redirs", "--noproxy", "--output-dir", "--dump-header",
        "--cert-type", "--key-type", "--unix-socket", "--max-filesize", "--trace", "--trace-ascii", "--stderr", "--pinnedpubkey",
        "--form-string", "--aws-sigv4", "--url-query", "--local-port", "--socks5", "--socks5-hostname", "--preproxy"
    ]

    private struct Reader {
        var words: ArraySlice<String>
        private var url: String?
        private var method: String?
        private var headers: [HeaderField] = []
        private var data: [String] = []
        private var separator = "&"
        /// Written by an option such as -u, which loses to a header of the same name.
        private var implied: [(name: String, value: String)] = []
        private var removed: Set<String> = []
        private(set) var ignored: [String] = []
        private var isHead = false
        private var isGet = false
        private var hasBody = false

        init(words: ArraySlice<String>) { self.words = words }

        mutating func read() -> Bool {
            while let word = words.popFirst() {
                if word == "--next" {
                    ignored.append("the requests after --next")
                    break
                } else if word.hasPrefix("--"), word.count > 2 {
                    guard apply(word, nil) else { return false }
                } else if word.hasPrefix("-"), word.count > 1 {
                    guard readShort(word.dropFirst()) else { return false }
                } else if word != "--" {
                    address(word)
                }
            }
            return url != nil
        }

        /// Letters can be joined, and the rest of the word is the value of the first one that takes one.
        private mutating func readShort(_ letters: Substring) -> Bool {
            var letters = letters
            while let letter = letters.popFirst() {
                let short = "-\(letter)"
                let takesValue = withValue.contains(short) || (longNames[letter] != nil && !"IG".contains(letter))
                guard apply(longNames[letter] ?? short, takesValue && !letters.isEmpty ? String(letters) : nil) else { return false }
                if takesValue { return true }
            }
            return true
        }

        /// False when a value is missing.
        private mutating func apply(_ option: String, _ attached: String?) -> Bool {
            func value() -> String? { attached ?? words.popFirst() }
            switch option {
            case "--head": isHead = true
            case "--get": isGet = true
            case "--request", "--header", "--url", "--user", "--oauth2-bearer", "--cookie", "--user-agent", "--referer",
                 "--data", "--data-ascii", "--data-raw", "--data-binary", "--data-urlencode", "--json", "--form", "--upload-file":
                guard let value = attached ?? words.popFirst() else { return false }
                take(option, value)
            default:
                if withValue.contains(option), attached == nil, words.popFirst() == nil { return false }
                if ["-k", "--insecure"].contains(option) {
                    ignored.append("\(option) (you approve a certificate when the reply asks)")
                } else if ["-L", "--location"].contains(option) {
                    ignored.append("\(option) (you follow a redirect with a tap)")
                } else if !silent.contains(option) {
                    ignored.append(option)
                }
            }
            return true
        }

        private mutating func take(_ option: String, _ value: String) {
            switch option {
            case "--request": method = value
            case "--url": address(value)
            case "--header": header(value)
            case "--user": implied.append(("Authorization", "Basic " + Data((value.contains(":") ? value : value + ":").utf8).base64EncodedString()))
            case "--oauth2-bearer": implied.append(("Authorization", "Bearer " + value))
            case "--user-agent": implied.append(("User-Agent", value))
            case "--referer": implied.append(("Referer", value))
            case "--cookie":
                // Without "=" it names a cookie file.
                if value.contains("=") { implied.append(("Cookie", value)) } else { ignored.append("cookies from the file \(value)") }
            case "--form", "--upload-file":
                hasBody = true
                if method == nil, option == "--upload-file" { method = "PUT" }
                ignored.append(option == "--form" ? "the form field \(value.prefix { $0 != "=" })" : "the file \(value)")
            default: addData(option, value)
            }
        }

        private mutating func address(_ text: String) {
            if url == nil { url = text.contains("://") ? text : "http://" + text } else { ignored.append(text) }
        }

        private mutating func header(_ text: String) {
            if text.hasPrefix("@") { return ignored.append("headers from the file \(text.dropFirst())") }
            guard let end = text.firstIndex(where: { ":;".contains($0) }) else { return }
            let name = text[..<end].trimmingCharacters(in: .whitespaces)
            let value = text[text.index(after: end)...].trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { return }
            // "Name:" removes a header curl would add; "Name;" sends it empty.
            if value.isEmpty, text[end] == ":" { removed.insert(name.lowercased()) } else if text[end] == ":" || value.isEmpty {
                headers.append(RequestDraft.importedHeader(name, value))
            }
        }

        private mutating func addData(_ option: String, _ value: String) {
            hasBody = true
            if option == "--json" {
                separator = ""
                implied += [("Content-Type", "application/json"), ("Accept", "application/json")]
            }
            if option == "--data-urlencode" {
                let mark = value.firstIndex { "=@".contains($0) }
                if let mark, value[mark] == "@" { return file(String(value[value.index(after: mark)...])) }
                let name = mark.map { String(value[..<$0]) } ?? ""
                let content = CurlCommand.encoded(mark.map { String(value[value.index(after: $0)...]) } ?? value)
                data.append(name.isEmpty ? content : name + "=" + content)
            } else if option != "--data-raw", value.hasPrefix("@") {
                file(String(value.dropFirst()))
            } else {
                data.append(value)
            }
        }

        private mutating func file(_ name: String) {
            ignored.append(name == "-" ? "the body from standard input" : "the body from the file \(name)")
        }

        var result: Parsed {
            var url = self.url ?? ""
            var body: String? = data.isEmpty ? nil : data.joined(separator: separator)
            if isGet, let query = body {
                let fragment = url.firstIndex(of: "#").map { String(url[$0...]) } ?? ""
                url = String(url.dropLast(fragment.count))
                url += (url.contains("?") ? "&" : "?") + query + fragment
                body = nil
            }
            var headers = self.headers
            let given = removed.union(headers.map { $0.name.lowercased() })
            var added: Set<String> = []
            for (name, value) in implied where !given.contains(name.lowercased()) && added.insert(name).inserted {
                headers.append(RequestDraft.importedHeader(name, value))
            }
            if body != nil, !given.contains("content-type"), !added.contains("Content-Type") {
                headers.append(HeaderField(name: "Content-Type", value: "application/x-www-form-urlencoded"))
            }
            let method = self.method ?? (isHead ? "HEAD" : isGet || !hasBody ? "GET" : "POST")
            return Parsed(draft: RequestDraft(method: method, url: url, headers: headers, body: body, origin: .curl), ignored: ignored)
        }
    }

    private static func encoded(_ text: String) -> String {
        text.utf8.map { byte in
            let isPlain = (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte) || "-._~".utf8.contains(byte)
            return isPlain ? String(UnicodeScalar(byte)) : String(format: "%%%02X", byte)
        }.joined()
    }

    // MARK: Shell words

    /// The words of the first command, as a shell splits them; nil when a quote is left open.
    private static func words(_ text: String) -> [String]? {
        // By UTF-16 unit, because $'…' writes characters as such units.
        let units = Array(text.replacingOccurrences(of: "\r\n", with: "\n").utf16)
        var words: [String] = [], word: [UInt16]?
        var index = 0
        func at(_ position: Int) -> Character? {
            position < units.count ? Unicode.Scalar(units[position]).map(Character.init) ?? "\u{FFFD}" : nil
        }
        func endWord() {
            if let done = word { words.append(String(decoding: done, as: UTF16.self)) }
            word = nil
        }
        scan: while let character = at(index) {
            index += 1
            switch character {
            case "'":
                guard let end = units[index...].firstIndex(of: 39) else { return nil }
                word = (word ?? []) + units[index..<end]
                index = end + 1
            case "\"":
                var inside = word ?? []
                while true {
                    guard let next = at(index) else { return nil }
                    index += 1
                    if next == "\"" { break }
                    if next == "\\", let escaped = at(index), "\"\\$`\n".contains(escaped) {
                        if escaped != "\n" { inside.append(units[index]) }
                        index += 1
                    } else {
                        inside.append(units[index - 1])
                    }
                }
                word = inside
            case "$" where at(index) == "'":
                guard let (value, end) = ansiQuoted(units, from: index + 1) else { return nil }
                word = (word ?? []) + value
                index = end
            case "\\":
                guard let escaped = at(index) else { break }
                if escaped != "\n" { word = (word ?? []) + [units[index]] }
                index += 1
            case "\n":
                endWord()
                while let next = at(index), next.isWhitespace { index += 1 }
                // Copied text can lose the backslash before a line break, so a line of options still belongs to the command.
                if !words.isEmpty, at(index) != "-" { break scan }
            case "|", ";", "&", ">", "<", "#":
                let startsWord = word == nil
                let endsWord = at(index).map(\.isWhitespace) ?? true
                if startsWord || (character != "#" && endsWord) { break scan }
                word?.append(units[index - 1])
            case _ where character.isWhitespace: endWord()
            default: word = (word ?? []) + [units[index - 1]]
            }
        }
        endWord()
        return words
    }

    /// The inside of $'…', which browsers write for text with line breaks or special characters.
    private static func ansiQuoted(_ units: [UInt16], from start: Int) -> ([UInt16], Int)? {
        let plain: [Character: UInt16] = ["n": 10, "r": 13, "t": 9, "a": 7, "b": 8, "e": 27, "f": 12, "v": 11, "\\": 92, "'": 39, "\"": 34, "?": 63]
        var result: [UInt16] = [], index = start
        while index < units.count {
            let unit = units[index]
            index += 1
            if unit == 39 { return (result, index) }
            guard unit == 92 else {
                result.append(unit)
                continue
            }
            guard index < units.count, let kind = Unicode.Scalar(units[index]).map(Character.init) else { return nil }
            index += 1
            if let value = plain[kind] {
                result.append(value)
            } else if let limit = ["u": 4, "x": 2][kind] {
                let digits = units[index...].prefix(limit).prefix { Unicode.Scalar($0).map { Character($0).isHexDigit && $0.isASCII } ?? false }
                // A byte above 7F is part of a character this reader would get wrong.
                guard let value = UInt16(String(decoding: digits, as: UTF16.self), radix: 16), kind == "u" || value < 128 else { return nil }
                result.append(value)
                index += digits.count
            } else {
                return nil
            }
        }
        return nil
    }
}
