import Foundation

/// What a page holds beside its title. One pass over the bytes, so a page made to be slow is not.
struct HTMLPage {
    private(set) var generator: String?
    private(set) var headings: [String] = []
    private(set) var metas: [(name: String, value: String)] = []
    private(set) var text = ""
    private(set) var scripts: [String] = []
    private(set) var styles: [String] = []
    private(set) var paths: [String] = []
    private(set) var comments: [String] = []

    /// Tags inside a word or a line; every other one separates words.
    private static let inline: Set<String> = ["a", "abbr", "b", "big", "code", "em", "font", "i", "mark", "s", "small", "span", "strong", "sub", "sup", "tt", "u"]

    init(_ body: String) {
        let bytes = Array(body.utf8)
        var at = 0, textBytes: [UInt8] = [], headingStart: Int?
        // Set once a quote or a ">" has no partner, so it is not looked for again.
        var ignoresQuotes = false, hasMoreTags = true
        func string(_ range: Range<Int>) -> String { String(bytes: bytes[range], encoding: .utf8) ?? "" }

        while at < bytes.count {
            guard bytes[at] == UInt8(ascii: "<"), hasMoreTags, at + 1 < bytes.count, Self.startsTag(bytes[at + 1]) else {
                textBytes.append(bytes[at])
                at += 1
                continue
            }
            if bytes[at...].starts(with: Array("<!--".utf8)) {
                let start = at + 4, end = Self.find("-->", in: bytes, from: start)
                Self.add(string(start..<(end ?? bytes.count)), to: &comments)
                at = end.map { $0 + 3 } ?? bytes.count
                continue
            }
            var end = Self.tagEnd(bytes, from: at + 1, readsQuotes: !ignoresQuotes)
            if end == nil, !ignoresQuotes {
                ignoresQuotes = true
                end = Self.tagEnd(bytes, from: at + 1, readsQuotes: false)
            }
            guard let end else { hasMoreTags = false; continue }
            let isClosing = bytes[at + 1] == UInt8(ascii: "/")
            let tag = Tag(Array(bytes[(at + (isClosing ? 2 : 1))..<end]))
            at = end + 1
            if !Self.inline.contains(tag.name) { textBytes.append(0x20) }
            if tag.name.count == 2, tag.name.first == "h", let level = tag.name.last, "123456".contains(level) {
                if isClosing, let start = headingStart {
                    Self.add(String(bytes: textBytes[start...], encoding: .utf8) ?? "", to: &headings)
                    headingStart = nil
                } else if !isClosing { headingStart = textBytes.count }
            }
            guard !isClosing else { continue }
            read(tag)
            // The title is shown as itself.
            if ["script", "style", "title"].contains(tag.name) {
                let close = Self.find("</" + tag.name, in: bytes, from: at) ?? bytes.count
                if tag.name == "script" { Self.add(string(at..<close), to: &scripts) }
                if tag.name == "style" { Self.add(string(at..<close), to: &styles) }
                at = close
            }
        }
        text = Self.collapsed(String(bytes: textBytes, encoding: .utf8) ?? "")
    }

    private mutating func read(_ tag: Tag) {
        for (name, value) in tag.attributes where ["src", "href", "action"].contains(name) { Self.add(value, to: &paths) }
        guard tag.name == "meta" else { return }
        func value(_ name: String) -> String? { tag.attributes.first { $0.name == name }?.value }
        if let charset = value("charset") { metas.append(("charset", charset)) }
        guard let content = value("content"), let name = value("name") ?? value("property") ?? value("http-equiv") ?? value("itemprop") else { return }
        if generator == nil, name.lowercased() == "generator" { generator = content } else { metas.append((name, content)) }
    }

    private static func add(_ text: String, to list: inout [String]) {
        let text = collapsed(text)
        if !text.isEmpty { list.append(text) }
    }

    private static func collapsed(_ text: String) -> String { text.split(whereSeparator: \.isWhitespace).joined(separator: " ") }

    private static func startsTag(_ byte: UInt8) -> Bool {
        (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte) || byte == UInt8(ascii: "/") || byte == UInt8(ascii: "!") || byte == UInt8(ascii: "?")
    }

    /// The index of the ">" that ends a tag, past any inside quotes.
    private static func tagEnd(_ bytes: [UInt8], from start: Int, readsQuotes: Bool) -> Int? {
        var quote: UInt8?
        for index in start..<bytes.count {
            let byte = bytes[index]
            if let open = quote {
                if byte == open { quote = nil }
            } else if readsQuotes, byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "'") {
                quote = byte
            } else if byte == UInt8(ascii: ">") { return index }
        }
        return nil
    }

    /// Ignores the case of ASCII letters.
    private static func find(_ text: String, in bytes: [UInt8], from start: Int) -> Int? {
        let wanted = Array(text.utf8)
        guard start + wanted.count <= bytes.count else { return nil }
        return (start...(bytes.count - wanted.count)).first { index in
            wanted.indices.allSatisfy { lower(bytes[index + $0]) == wanted[$0] }
        }
    }

    private static func lower(_ byte: UInt8) -> UInt8 { (0x41...0x5A).contains(byte) ? byte | 0x20 : byte }

    private struct Tag {
        var name = ""
        var attributes: [(name: String, value: String)] = []

        init(_ bytes: [UInt8]) {
            var at = 0
            func isSpace(_ byte: UInt8) -> Bool { byte <= 0x20 || byte == UInt8(ascii: "/") }
            func word(until isEnd: (UInt8) -> Bool) -> String {
                let start = at
                while at < bytes.count, !isEnd(bytes[at]) { at += 1 }
                return String(bytes: bytes[start..<at], encoding: .utf8) ?? ""
            }
            name = word(until: isSpace).lowercased()
            while at < bytes.count {
                if isSpace(bytes[at]) { at += 1; continue }
                let start = at
                let key = word { isSpace($0) || $0 == UInt8(ascii: "=") }.lowercased()
                while at < bytes.count, bytes[at] <= 0x20 { at += 1 }
                guard at < bytes.count, bytes[at] == UInt8(ascii: "=") else {
                    if at == start { at += 1 }
                    continue
                }
                at += 1
                while at < bytes.count, bytes[at] <= 0x20 { at += 1 }
                guard at < bytes.count else { return }
                if bytes[at] == UInt8(ascii: "\"") || bytes[at] == UInt8(ascii: "'") {
                    let quote = bytes[at]
                    at += 1
                    attributes.append((key, word { $0 == quote }))
                    at += 1
                } else {
                    attributes.append((key, word { $0 <= 0x20 }))
                }
            }
        }
    }
}
