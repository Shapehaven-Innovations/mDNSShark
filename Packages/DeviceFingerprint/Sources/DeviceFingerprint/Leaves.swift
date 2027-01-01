import Foundation

/// One value of a structured reply and where it stood. A repeated name carries its index: "device", "device[1]".
public struct Leaf: Equatable, Sendable {
    public let path: [String]
    public let value: String

    /// The last name of the path without its index.
    public var name: String { Self.name(path.last ?? "") }

    static func name(_ step: String) -> String { String(step.prefix { $0 != "[" }) }
}

/// The values of a structured reply in order, the first `limit` of them.
public struct Leaves: Equatable, Sendable {
    public static let limit = 300

    public internal(set) var kept: [Leaf] = []
    public internal(set) var more = 0
    /// False when the reply broke off or was malformed; what came before is kept.
    public internal(set) var isComplete = true
    /// True for JSON, whose names say little without the ones above them.
    public internal(set) var isDotted = false

    /// Why values are missing, nil when none are.
    public var incomplete: String? {
        let parts = [more > 0 ? "\(kept.count) fields kept, \(DeviceFact.grouped(more)) more" : nil, isComplete ? nil : "Ends early"].compactMap { $0 }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }

    mutating func add(_ value: String, at path: () -> [String]) {
        if kept.count < Self.limit { kept.append(Leaf(path: path(), value: value)) } else { more += 1 }
    }
}

extension [Leaf] {
    /// Every value but those at `known` paths, under the name the device used.
    public func facts(source: EnrichmentSource, origin: String? = nil, known: Set<[String]> = [], isDotted: Bool = false) -> [DeviceFact] {
        filter { !known.contains($0.path) }.compactMap {
            DeviceFact(label: isDotted ? $0.path.joined(separator: ".") : $0.name, value: $0.value.isEmpty ? "(empty)" : $0.value, source: source, origin: origin, isDeviceLabel: true)
        }
    }
}

/// Reads any JSON reply, its names sorted because JSON gives them no order. Nil when it is none or broke off.
public enum JSONLeaves {
    public static func read(_ json: Data) -> Leaves? {
        guard let root = try? JSONSerialization.jsonObject(with: json) else { return nil }
        return walk(root)
    }

    /// Values nested deeper are only counted.
    static let maxDepth = 256

    /// Without recursion, so a deep reply cannot overflow the stack.
    static func walk(_ root: Any) -> Leaves {
        var leaves = Leaves()
        leaves.isDotted = true
        var open: [(value: Any, path: [String], depth: Int)] = [(root, [], 0)]
        while let (value, path, depth) = open.popLast() {
            let isShown = depth < maxDepth
            if let object = value as? [String: Any], !object.isEmpty {
                open += object.sorted { $0.key > $1.key }.map { ($0.value, isShown ? path + [$0.key] : path, depth + 1) }
            } else if let list = value as? [Any], !list.isEmpty {
                open += list.enumerated().reversed().map { ($1, isShown ? path.dropLast() + ["\(path.last ?? "")[\($0)]"] : path, depth + 1) }
            } else if depth > maxDepth {
                leaves.more += 1
            } else {
                let text = switch value {
                case let text as String: text
                case let number as NSNumber: CFGetTypeID(number) == CFBooleanGetTypeID() ? String(number.boolValue) : number.stringValue
                case is NSNull: "null"
                default: ""
                }
                leaves.add(text) { path }
            }
        }
        return leaves
    }
}

/// Reads any XML reply. Nothing is fetched for it and no entity it defines is expanded.
public enum XMLLeaves {
    public static func read(_ xml: Data) -> Leaves {
        let delegate = Delegate()
        let parser = XMLParser(data: escaped(xml))
        parser.delegate = delegate
        let isComplete = parser.parse()
        delegate.leaves.isComplete = isComplete
        return delegate.leaves
    }

    private static let entities = ["amp;", "lt;", "gt;", "quot;", "apos;", "#"].map { Array($0.utf8) }

    /// Many devices send a bare "&", or Latin-1 bytes in a reply that says UTF-8, and the parser stops at either.
    private static func escaped(_ xml: Data) -> Data {
        // UTF-16 starts with a byte order mark and has other rules.
        guard !xml.starts(with: [0xFF, 0xFE]), !xml.starts(with: [0xFE, 0xFF]) else { return xml }
        let start = (String(data: xml.prefix(200), encoding: .isoLatin1) ?? "").lowercased()
        let isUTF8 = !start.contains("encoding=") || start.contains("utf-8")
        let bytes = isUTF8 ? Array(HTTPBannerParser.text(xml).utf8) : Array(xml)
        var out = Data(capacity: bytes.count), at = 0, isCDATA = false
        while at < bytes.count {
            if bytes[at] == UInt8(ascii: "<"), bytes[at...].starts(with: Array("<![CDATA[".utf8)) { isCDATA = true }
            if isCDATA, bytes[at] == UInt8(ascii: "]"), bytes[at...].starts(with: Array("]]>".utf8)) { isCDATA = false }
            out.append(bytes[at])
            at += 1
            if bytes[at - 1] == UInt8(ascii: "&"), !isCDATA, !entities.contains(where: { bytes[at...].starts(with: $0) }) { out.append(contentsOf: Array("amp;".utf8)) }
        }
        return out
    }

    private final class Delegate: NSObject, XMLParserDelegate {
        private struct Element {
            let step: String
            var text = ""
            var children: [String: Int] = [:]
        }
        var leaves = Leaves()
        private var open: [Element] = []

        func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?, attributes: [String: String] = [:]) {
            var index = 0
            if let last = open.indices.last {
                index = open[last].children[name, default: 0]
                open[last].children[name] = index + 1
            }
            open.append(Element(step: index == 0 ? name : "\(name)[\(index)]"))
        }

        func parser(_ parser: XMLParser, foundCharacters text: String) {
            guard let last = open.indices.last else { return }
            open[last].text += text
        }

        func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
            guard let element = open.last else { return }
            let text = element.text.trimmingCharacters(in: .whitespacesAndNewlines)
            // Text beside child elements is a value too; without any, an element with children is none.
            if element.children.isEmpty || !text.isEmpty { leaves.add(text) { open.map(\.step) } }
            open.removeLast()
        }
    }
}
