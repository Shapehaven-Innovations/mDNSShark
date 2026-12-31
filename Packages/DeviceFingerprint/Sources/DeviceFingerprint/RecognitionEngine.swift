import Foundation

/// What the evidence of one device says about it, each answer with where it came from.
public struct Recognition: Equatable, Sendable {
    public struct Answer: Equatable, Sendable {
        public var value: String
        public var certainty: RecognitionTable.Certainty
        public var reason: String
        /// True for a distribution such as Debian, which a product that names itself may run on.
        public var isDistribution = false
    }

    /// A `DeviceKind` raw value.
    public var type: Answer?
    public var name: Answer?
    public var system: Answer?

    public init(type: Answer? = nil, name: Answer? = nil, system: Answer? = nil) { (self.type, self.name, self.system) = (type, name, system) }
}

public enum RecognitionEngine {
    /// Longer values are cut before matching, and the mark at the cut keeps a pattern from reading the cut as the end.
    private static let maxLength = DeviceFact.maxValueLength

    /// The strongest matching rule wins per answer, whatever order the evidence arrived in. A distribution gives way to a product found on it.
    public static func recognize(_ evidence: RecognitionEvidence, table: RecognitionTable = .bundled) -> Recognition {
        var result = Recognition()
        guard !evidence.isEmpty else { return result }
        var systems: [(strength: Int, layer: Int, answer: Recognition.Answer)] = []
        for entry in table.ranked {
            guard let match = match(entry, evidence) else { continue }
            let layer = entry.row.layer ?? .product
            func answer(_ value: String) -> Recognition.Answer { .init(value: value, certainty: entry.rule.certainty, reason: entry.rule.reason) }
            if result.type == nil, let type = entry.row.type { result.type = answer(type) }
            if result.name == nil, let name = entry.row.name { result.name = answer(name) }
            if let system = entry.rule.system {
                let filled = fill(system, version: match.version)
                var found = answer(entry.rule.certainty == .likely ? likely(filled) : filled)
                found.isDistribution = layer == .distribution
                systems.append((entry.rule.strength.rank, layer.rank, found))
            }
        }
        result.system = system(from: systems, apple: AppleVersionTable.answer(evidence))
        return result
    }

    /// `systems` is strongest first. The AirPlay version ranks after a service of one platform and before a bare model.
    private static func system(from systems: [(strength: Int, layer: Int, answer: Recognition.Answer)], apple: Recognition.Answer?) -> Recognition.Answer? {
        if let apple, systems.first.map({ $0.strength > RecognitionTable.Strength.platformService.rank }) ?? true { return apple }
        guard let layer = systems.map(\.layer).min() else { return nil }
        return systems.first { $0.layer == layer }?.answer
    }

    /// Puts the version in, or drops its place and the space before it.
    static func fill(_ system: String, version: String?) -> String {
        guard let version else { return system.replacingOccurrences(of: " $1", with: "").replacingOccurrences(of: "$1", with: "") }
        return system.replacingOccurrences(of: "$1", with: version)
    }

    private static func likely(_ system: String) -> String { system.hasSuffix("likely)") ? system : "\(system) (likely)" }

    private struct Match { var version: String? }

    /// Nil when a condition does not hold.
    private static func match(_ entry: RecognitionTable.CompiledRule, _ evidence: RecognitionEvidence) -> Match? {
        var version: String?
        for condition in entry.conditions {
            var holds = false
            for value in values(condition.target, evidence) {
                switch condition.test {
                case .equals(let text): holds = holds || value.compare(text, options: .caseInsensitive) == .orderedSame
                case .prefix(let text): holds = holds || value.range(of: text, options: [.caseInsensitive, .anchored]) != nil
                case .regex(let regex):
                    guard let found = regex.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)) else { continue }
                    holds = true
                    guard version == nil, regex.numberOfCaptureGroups > 0, let range = Range(found.range(at: 1), in: value) else { continue }
                    let captured = String(value[range])
                    if OSInference.isVersion(captured) { version = captured }
                }
            }
            guard holds else { return nil }
        }
        return Match(version: version)
    }

    /// Sorted, so two values that both match give the same version in every scan.
    private static func values(_ target: RecognitionTable.Target, _ evidence: RecognitionEvidence) -> [String] {
        let found: [String]
        switch target {
        case .field(let field): found = evidence.values[field] ?? []
        case .txt(let service, let key):
            found = evidence.txt.filter { same($0.key, service) }.values.joined().flatMap { record in record.filter { same($0.key, key) }.values }
        }
        return found.sorted().map { $0.count > maxLength ? $0.prefix(maxLength) + "…" : $0 }
    }

    /// Service types and TXT keys do not depend on case.
    private static func same(_ a: String, _ b: String) -> Bool { a.compare(b, options: .caseInsensitive) == .orderedSame }
}
