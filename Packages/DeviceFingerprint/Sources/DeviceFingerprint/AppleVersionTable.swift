import Foundation

/// The system version behind an AirPlay source version (`srcvers`, `vs`), which Apple devices send even when they leave `osvers` out.
public enum AppleVersionTable {
    /// Pairs reported together: https://github.com/postlund/pyatv/issues/2885, 2517, 2257, 1909 and 1802. The Mac used other numbers up to 15.
    private static let generations: [(range: Range<Int>, version: Int, macOS: Int)] = [
        (600..<660, 15, 12), (660..<710, 16, 13), (710..<800, 17, 14), (800..<900, 18, 15), (900..<1000, 26, 26), (1000..<1100, 27, 27)
    ]

    /// "macOS 15 (likely)", nil for a model or a number that is not in the table, such as the 377 that other makers' TVs send.
    public static func system(model: String, srcvers: String) -> String? {
        guard OSInference.isVersion(srcvers), let major = srcvers.split(separator: ".").first.flatMap({ Int($0) }),
              let generation = generations.first(where: { $0.range.contains(major) }), let name = OSInference.appleSystem(model: model) else { return nil }
        switch name {
        case "macOS": return "macOS \(generation.macOS) (likely)"
        case "iOS", "iPadOS", "tvOS", "HomePod software": return "\(name) \(generation.version) (likely)"
        default: return nil
        }
    }

    /// Reads AirPlay records of a device whose maker is Apple; the model and the version must come from the same record.
    static func answer(_ evidence: RecognitionEvidence) -> Recognition.Answer? {
        guard evidence.values[.manufacturer]?.contains(where: { $0.contains("Apple") }) == true else { return nil }
        let records = ["_airplay._tcp", "_raop._tcp"].flatMap { evidence.txt[$0] ?? [] }
        let answers = records.compactMap { record -> Recognition.Answer? in
            guard let model = record["model"] ?? record["am"], let version = record["srcvers"] ?? record["vs"],
                  let system = system(model: model, srcvers: version) else { return nil }
            return .init(value: system, certainty: .likely, reason: "Worked out from the AirPlay version it sent, \(version)")
        }
        return answers.min { ($0.value, $0.reason) < ($1.value, $1.reason) }
    }
}
