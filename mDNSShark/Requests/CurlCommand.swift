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

    /// In UTF-16 units; longer clipboard text is not read.
    private static let maxLength = 1 << 20

    static func isCommand(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).range(of: #"^([$%]\s+)?curl\s"#, options: .regularExpression) != nil
    }

    /// The same shape as "Copy as cURL" on a captured request; nil when the address or the method cannot be written safely.
    static func format(_ draft: RequestDraft) -> String? {
        guard let url = RequestTargetPolicy.target(urlString: draft.url)?.url.absoluteString else { return nil }
        let tags = HeaderPolicy.tags(for: draft.headers)
        let headers = draft.headers.filter { $0.enabled && !$0.name.isEmpty && tags[$0.id] != .setByIOS }
        let body = draft.body.map { Data($0.utf8) }
        return CurlFormatter.command(method: RequestMethod.normalized(draft.method), url: url, headers: headers.map { HTTPHeaderField(name: $0.name, value: $0.value) },
                                     body: body, bodyLength: body?.count ?? 0)
    }

    /// Nil when the text is not one complete command with an address.
    static func parse(_ text: String) -> Parsed? {
        guard isCommand(text), case (var words, let variables)? = Self.words(text) else { return nil }
        if ["$", "%"].contains(words.first) { words.removeFirst() }
        var reader = Reader(words: words.dropFirst())
        guard reader.read() else { return nil }
        var result = reader.result
        result.ignored += variables.map { $0.hasPrefix("$") ? "\($0) (type its value where it stands)" : $0 }
        return result
    }

    // MARK: Options

    private static let longNames: [Character: String] = [
        "X": "--request", "H": "--header", "d": "--data", "u": "--user", "b": "--cookie", "A": "--user-agent", "e": "--referer",
        "I": "--head", "G": "--get", "F": "--form", "T": "--upload-file"
    ]
    /// They change what a terminal shows, or what this app does anyway.
    private static let silent: Set<String> = [
        "-s", "-S", "-v", "-i", "-f", "-N", "-#", "--silent", "--show-error", "--verbose", "--include", "--fail", "--basic",
        "--no-buffer", "--progress-bar", "--compressed"
    ]
    /// Options with a value that must not be read as the address: from "curl --help all" of 8.7.1, less those read here.
    private static let withValue = Set("""
        -c -C -D -E -K -m -o -P -Q -r -t -U -w -x -y -Y -z
        --abstract-unix-socket --alt-svc --aws-sigv4 --cacert --capath --cert --cert-type --ciphers --config --connect-timeout --connect-to
        --continue-at --cookie-jar --create-file-mode --crlfile --curves --delegation --dns-interface --dns-ipv4-addr --dns-ipv6-addr
        --dns-servers --doh-url --dump-header --ech --egd-file --engine --etag-compare --etag-save --expect100-timeout --form-string --ftp-account
        --ftp-alternative-to-user --ftp-method --ftp-port --ftp-ssl-ccc-mode --happy-eyeballs-timeout-ms --haproxy-clientip --hostpubmd5
        --hostpubsha256 --hsts --interface --ip-tos --ipfs-gateway --keepalive-cnt --keepalive-time --key --key-type --krb --libcurl
        --limit-rate --local-port --login-options --mail-auth --mail-from --mail-rcpt --max-filesize --max-redirs --max-time --netrc-file
        --noproxy --output --output-dir --parallel-max --pass --pinnedpubkey --preproxy --proto --proto-default --proto-redir --proxy
        --proxy-cacert --proxy-capath --proxy-cert --proxy-cert-type --proxy-ciphers --proxy-crlfile --proxy-header --proxy-key
        --proxy-key-type --proxy-pass --proxy-pinnedpubkey --proxy-service-name --proxy-tls13-ciphers --proxy-tlsauthtype
        --proxy-tlspassword --proxy-tlsuser --proxy-user --proxy1.0 --pubkey --quote --random-file --range --rate --request-target --resolve
        --retry --retry-delay --retry-max-time --sasl-authzid --service-name --socks4 --socks4a --socks5 --socks5-gssapi-service
        --socks5-hostname --speed-limit --speed-time --stderr --telnet-option --tftp-blksize --time-cond --tls-max --tls13-ciphers
        --tlsauthtype --tlspassword --tlsuser --trace --trace-ascii --trace-config --unix-socket --url-query --variable --vlan-priority
        --write-out
        """.split(whereSeparator: \.isWhitespace).map(String.init))
    /// curl asks the server first with these, so the password must not go out as a Basic login.
    private static let otherLogins: Set<String> = ["--digest", "--ntlm", "--ntlm-wb", "--negotiate", "--anyauth"]

    private struct Reader {
        var words: ArraySlice<String>
        private var addresses: [String] = []
        private var isGlobOff = false
        private var hasOtherLogin = false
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
                    addresses.append(word)
                }
            }
            return !addresses.isEmpty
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
                } else if otherLogins.contains(option) {
                    hasOtherLogin = true
                    ignored.append("\(option) and its login (only Basic logins are written here)")
                } else if ["-g", "--globoff"].contains(option) {
                    isGlobOff = true
                } else if !silent.contains(option) {
                    ignored.append(option)
                }
            }
            return true
        }

        private mutating func take(_ option: String, _ value: String) {
            switch option {
            case "--request": method = value
            case "--url": addresses.append(value)
            case "--header": header(value)
            case "--user": imply("Authorization", "Basic " + Data((value.contains(":") ? value : value + ":").utf8).base64EncodedString())
            case "--oauth2-bearer": imply("Authorization", "Bearer " + value)
            case "--user-agent": imply("User-Agent", value)
            case "--referer": imply("Referer", value)
            case "--cookie":
                // Without "=" it names a cookie file.
                if value.contains("=") { imply("Cookie", value) } else { ignored.append("cookies from the file \(value)") }
            case "--form", "--upload-file":
                hasBody = true
                if method == nil, option == "--upload-file" { method = "PUT" }
                ignored.append(option == "--form" ? "the form field \(value.prefix { $0 != "=" })" : "the file \(value)")
            default: addData(option, value)
            }
        }

        private static func hasScheme(_ text: String) -> Bool { text.range(of: "^[A-Za-z][A-Za-z0-9+.-]*://", options: .regularExpression) != nil }

        /// A later header of the same name wins, except that cookies add up.
        private mutating func imply(_ name: String, _ value: String) {
            guard let index = implied.firstIndex(where: { $0.name == name }) else { return implied.append((name, value)) }
            implied[index].value = name == "Cookie" ? implied[index].value + "; " + value : value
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
                imply("Content-Type", "application/json")
                imply("Accept", "application/json")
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
            var ignored = ignored
            // The value of an option this list does not know could stand before the address.
            let place = addresses.firstIndex(where: Self.hasScheme) ?? 0
            var url = addresses[place]
            ignored += addresses.indices.filter { $0 != place }.map { addresses[$0] }
            if !Self.hasScheme(url) { url = "http://" + url }
            if !isGlobOff, CurlCommand.hasPattern(url) {
                ignored.append("the pattern in the address (curl sends one request for each match)")
            }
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
            for (name, value) in implied where !given.contains(name.lowercased()) && !(hasOtherLogin && value.hasPrefix("Basic ")) {
                added.insert(name)
                headers.append(RequestDraft.importedHeader(name, value))
            }
            if body != nil, !given.contains("content-type"), !added.contains("Content-Type") {
                headers.append(HeaderField(name: "Content-Type", value: "application/x-www-form-urlencoded"))
            }
            let method = self.method ?? (isHead ? "HEAD" : isGet || !hasBody ? "GET" : "POST")
            return Parsed(draft: RequestDraft(method: method, url: url, headers: headers, body: body, origin: .curl), ignored: ignored)
        }
    }

    /// Whether curl would read "{a,b}" or "[1-3]" in it. Finds closed groups first, because one expression for all of it can take minutes.
    private static func hasPattern(_ url: String) -> Bool {
        var rest = url[...]
        while let group = rest.range(of: #"\{[^{}]*\}|\[[^\[\]:]+\]"#, options: .regularExpression) {
            if rest[group].contains(rest[group].first == "{" ? "," : "-") { return true }
            rest = rest[group.upperBound...]
        }
        return false
    }

    private static func encoded(_ text: String) -> String {
        text.utf8.map { byte in
            let isPlain = (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte) || "-._~".utf8.contains(byte)
            return isPlain ? String(UnicodeScalar(byte)) : String(format: "%%%02X", byte)
        }.joined()
    }

    // MARK: Shell words

    /// The words of the first command, as a shell splits them, and what the shell would have filled in; nil when a quote is left open.
    private static func words(_ text: String) -> (words: [String], variables: [String])? {
        // By UTF-16 unit, because $'…' writes characters as such units.
        let units = Array(text.replacingOccurrences(of: "\r\n", with: "\n").utf16)
        guard units.count <= maxLength else { return nil }
        var words: [String] = [], variables: [String] = [], word: [UInt16]?
        var index = 0, isFileName = false, isQuoted = false
        func at(_ position: Int) -> Character? {
            position < units.count ? Unicode.Scalar(units[position]).map(Character.init) ?? "\u{FFFD}" : nil
        }
        func add(_ part: some Collection<UInt16>) {
            if word == nil { word = [] }
            word?.append(contentsOf: part)
        }
        func endWord() {
            if let done = word {
                if isFileName { isFileName = false } else { words.append(String(decoding: done, as: UTF16.self)) }
            }
            word = nil
            isQuoted = false
        }
        func noteVariable(at start: Int) {
            guard let next = at(start + 1) else { return }
            var name: String?
            if at(start) == "`" || next == "(" {
                name = "the output of a shell command"
            } else if next == "{" || next == "_" || (next.isLetter && next.isASCII) {
                let rest = units[(start + 1)...].prefix(80)
                let part = next == "{" ? rest.prefix { $0 != 125 } + [125] : rest.prefix {
                    Unicode.Scalar($0).map { $0 == "_" || ($0.isASCII && $0.properties.isAlphabetic) || ("0"..."9").contains($0) } ?? false
                }
                name = "$" + String(decoding: part, as: UTF16.self)
            }
            if let name, !variables.contains(name) { variables.append(name) }
        }
        scan: while let character = at(index) {
            index += 1
            if "'\"\\".contains(character) { isQuoted = true }
            switch character {
            case "'":
                guard let end = units[index...].firstIndex(of: 39) else { return nil }
                add(units[index..<end])
                index = end + 1
            case "\"":
                add([])
                while true {
                    guard let next = at(index) else { return nil }
                    index += 1
                    if next == "\"" { break }
                    if next == "\\", let escaped = at(index), "\"\\$`\n".contains(escaped) {
                        if escaped != "\n" { add(units[index...index]) }
                        index += 1
                    } else {
                        if "$`".contains(next) { noteVariable(at: index - 1) }
                        add(units[(index - 1)..<index])
                    }
                }
            case "$" where at(index) == "'":
                guard let (value, end) = ansiQuoted(units, from: index + 1) else { return nil }
                isQuoted = true
                add(value)
                index = end
            case "\\":
                guard let escaped = at(index) else { break }
                if escaped != "\n" { add(units[index...index]) }
                index += 1
            case "\n":
                endWord()
                while let next = at(index), next.isWhitespace { index += 1 }
                // Copied text can lose the backslash before a line break, so a line of options still belongs to the command.
                if !words.isEmpty, at(index) != "-" { break scan }
            case ">", "<":
                // "2>file" and "&>file": the number or sign before it is not a word, and the file name after it is not one either.
                if !isQuoted, word?.allSatisfy({ (48...57).contains($0) }) == true { word = nil }
                endWord()
                while let next = at(index), "<>&".contains(next) { index += 1 }
                isFileName = true
            case "&" where word == nil && at(index) == ">": break
            case "|", ";", "&", "#":
                let startsWord = word == nil
                let endsWord = at(index).map(\.isWhitespace) ?? true
                if startsWord || (character != "#" && endsWord) { break scan }
                add(units[(index - 1)..<index])
            case _ where character.isWhitespace: endWord()
            default:
                if "$`".contains(character) { noteVariable(at: index - 1) }
                add(units[(index - 1)..<index])
            }
        }
        endWord()
        return (words, variables)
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
