import Foundation

/// ISO 8601 dates with milliseconds, rounded so that a written date reads back equal.
enum ExchangeDate {
    private static let style = Date.ISO8601FormatStyle(includingFractionalSeconds: true)

    static func string(from date: Date) -> String {
        // The style cuts instead of rounding, so land just above the millisecond.
        let milliseconds = (date.timeIntervalSince1970 * 1000).rounded()
        return Date(timeIntervalSince1970: (milliseconds + 0.2) / 1000).formatted(style)
    }

    static func date(from text: String) -> Date? {
        guard let date = (try? style.parse(text)) ?? (try? Date.ISO8601FormatStyle().parse(text)) else { return nil }
        return Date(timeIntervalSince1970: (date.timeIntervalSince1970 * 1000).rounded() / 1000)
    }
}

/// One JSON object per line, appended by the extension and tailed by the app.
public enum ExchangeLineCoding {
    /// JSON plus "\n". JSON escapes line breaks inside strings, so the only raw one ends the line.
    public static func encode(_ record: HTTPExchangeRecord) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .custom { date, encoder in
            var container = encoder.singleValueContainer()
            try container.encode(ExchangeDate.string(from: date))
        }
        var line = try encoder.encode(record)
        line.append(10)
        return line
    }

    /// Reads complete lines only; unreadable lines and newer schemas are skipped but still count as consumed.
    public static func decode(_ data: Data) -> (records: [HTTPExchangeRecord], consumed: Int) {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            guard let date = ExchangeDate.date(from: try container.decode(String.self)) else {
                throw DecodingError.dataCorruptedError(in: container, debugDescription: "Not an ISO 8601 date")
            }
            return date
        }
        var records: [HTTPExchangeRecord] = []
        var lineStart = data.startIndex
        while let lineEnd = data[lineStart...].firstIndex(of: 10) {
            if lineEnd > lineStart, let record = try? decoder.decode(HTTPExchangeRecord.self, from: data[lineStart..<lineEnd]) {
                records.append(record)
            }
            lineStart = lineEnd + 1
        }
        return (records, lineStart - data.startIndex)
    }
}
