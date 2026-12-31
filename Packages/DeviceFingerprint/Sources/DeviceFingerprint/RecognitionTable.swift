import Foundation

/// The bundled rules that name a device's type, name and system from what it sent.
public struct RecognitionTable: Sendable {
    /// `stated` when the device sent the answer itself, `likely` when the app worked it out.
    public enum Certainty: String, Codable, Sendable { case stated, likely }

    /// Order is strength, strongest first.
    public enum Strength: String, CaseIterable, Codable, Sendable {
        case ownProtocol, mappedNumber, platformService, model, productHeader, hostName, manufacturer, generic

        var rank: Int { Self.allCases.firstIndex(of: self) ?? Self.allCases.count }
    }

    /// What a row's system is. A product runs on a distribution and a derived system is built from one, so the more specific one is shown.
    public enum Layer: String, CaseIterable, Codable, Sendable {
        case product, derived, distribution

        var rank: Int { Self.allCases.firstIndex(of: self) ?? 0 }
    }

    /// One test on one field; exactly one of `equals`, `prefix` and `regex` is set, and all ignore case.
    public struct Condition: Codable, Sendable {
        /// A `RecognitionEvidence.Field` raw value, or `txt:<service type>:<key>`.
        public var field: String
        public var equals: String?
        public var prefix: String?
        public var regex: String?
    }

    public struct Rule: Codable, Sendable {
        /// Every condition must hold.
        public var all: [Condition]
        /// May hold `$1`, the first capture group of the rule's regex.
        public var system: String?
        public var certainty: Certainty
        public var strength: Strength
        /// Where the answer comes from, as shown on the device page.
        public var reason: String
        public var source: String
        public var testedOnHardware: Bool
    }

    public struct Row: Codable, Sendable {
        public var id: String
        public var name: String?
        /// A `DeviceKind` raw value.
        public var type: String?
        /// Nil means a product.
        public var layer: Layer?
        public var rules: [Rule]
    }

    public enum TableError: Error, Equatable { case unknownField(String), notOneTest(String), noCondition(String) }

    public let rows: [Row]
    /// Every rule with its patterns compiled, strongest first; ties go by row id, then by the order in the row.
    let ranked: [CompiledRule]

    private struct File: Codable { var rows: [Row] }

    public init(json: Data) throws { try self.init(rows: JSONDecoder().decode(File.self, from: json).rows) }

    init(rows: [Row]) throws {
        self.rows = rows
        ranked = try rows.flatMap { row in try row.rules.enumerated().map { try CompiledRule(row: row, index: $0.offset, rule: $0.element) } }
            .sorted { ($0.rule.strength.rank, $0.row.id, $0.index) < ($1.rule.strength.rank, $1.row.id, $1.index) }
    }

    /// Empty when the resource is missing or broken; never crashes.
    public static let bundled: RecognitionTable = {
        guard let url = Bundle.module.url(forResource: "recognition", withExtension: "json"), let data = try? Data(contentsOf: url),
              let table = try? RecognitionTable(json: data) else { return RecognitionTable() }
        return table
    }()

    private init() { (rows, ranked) = ([], []) }

    /// What a condition reads.
    enum Target: Equatable, Sendable {
        case field(RecognitionEvidence.Field)
        case txt(service: String, key: String)

        init?(_ text: String) {
            if let field = RecognitionEvidence.Field(rawValue: text) { self = .field(field); return }
            let parts = text.split(separator: ":", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
            guard parts.count == 3, parts[0] == "txt", !parts[1].isEmpty, !parts[2].isEmpty else { return nil }
            self = .txt(service: parts[1], key: parts[2])
        }
    }

    struct CompiledCondition: Sendable {
        enum Test: Sendable { case equals(String), prefix(String), regex(NSRegularExpression) }
        let target: Target
        let test: Test

        init(_ condition: Condition) throws {
            guard let target = Target(condition.field) else { throw TableError.unknownField(condition.field) }
            self.target = target
            switch (condition.equals, condition.prefix, condition.regex) {
            case (let text?, nil, nil): test = .equals(text)
            case (nil, let text?, nil): test = .prefix(text)
            case (nil, nil, let pattern?): test = .regex(try NSRegularExpression(pattern: pattern, options: .caseInsensitive))
            default: throw TableError.notOneTest(condition.field)
            }
        }
    }

    struct CompiledRule: Sendable {
        let row: Row
        let index: Int
        let rule: Rule
        let conditions: [CompiledCondition]

        init(row: Row, index: Int, rule: Rule) throws {
            guard !rule.all.isEmpty else { throw TableError.noCondition(row.id) }
            (self.row, self.index, self.rule) = (row, index, rule)
            conditions = try rule.all.map(CompiledCondition.init)
        }
    }
}
