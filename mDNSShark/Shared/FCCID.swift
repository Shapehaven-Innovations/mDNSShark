// FCC ID parsing and the bundled grantee list. No UI, so a Mac app can reuse it.
import Foundation

enum FCCID {
    struct Match: Equatable {
        var id: String
        /// The label said "Contains FCC ID", so the ID is a radio module's.
        var isModule: Bool
    }

    static func normalize(_ text: String) -> String {
        String(text.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") })
    }

    static func isValid(_ id: String) -> Bool {
        id.wholeMatch(of: #/[A-Z0-9][A-Z0-9\-]{3,18}/#) != nil
    }

    /// Codes starting with a digit are 5 characters; older letter codes are 3.
    static func granteeCode(of id: String) -> String {
        String(id.prefix(id.first?.isNumber == true ? 5 : 3))
    }

    static func filingURL(_ id: String) -> URL? {
        isValid(id) ? URL(string: "https://fccid.io/\(id)") : nil
    }

    /// The ID after an "FCC ID" caption, from recognized label text.
    static func scan(_ text: String) -> Match? {
        let upper = text.uppercased()
        for caption in upper.matches(of: #/FCC\s*I\s*D\b\s*[:.#]?|FCCID[:.#]?/#) {
            let tokens = upper[caption.range.upperBound...].split(whereSeparator: \.isWhitespace).prefix(4)
            for (index, token) in tokens.enumerated() {
                let id = String(token)
                if id.hasPrefix("IC") { break }
                // Other label text can be read between the caption and the code, so a later token also needs a hyphen.
                guard isValid(id), id.contains(where: \.isNumber), index == 0 || id.contains("-") else { continue }
                let before = String(upper[..<caption.range.lowerBound].suffix(40))
                let isModule = before.contains(#/CONTAINS(\s+(TRANSMITTER\s+|RADIO\s+)?MODULE)?\s*$/#)
                return Match(id: id, isModule: isModule)
            }
        }
        return nil
    }
}

/// Company names by grantee code, from `fcc_grantees.txt` (FCC registrations to March 2021).
struct FCCGranteeDatabase {
    static let shared: FCCGranteeDatabase = {
        let url = Bundle.main.url(forResource: "fcc_grantees", withExtension: "txt")
        return FCCGranteeDatabase(text: url.flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? "")
    }()

    private let names: [String: String]

    init(text: String) {
        var names: [String: String] = [:]
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: "\t", maxSplits: 1)
            if parts.count == 2 { names[String(parts[0])] = String(parts[1]) }
        }
        self.names = names
    }

    func name(forFCCID id: String) -> String? {
        names[FCCID.granteeCode(of: id)]
    }
}
