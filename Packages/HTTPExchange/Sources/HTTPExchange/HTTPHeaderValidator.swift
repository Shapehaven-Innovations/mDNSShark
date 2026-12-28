import Foundation

/// RFC 9110 rules for a header the user writes, shared by the request tester and rewrite rules.
/// Captured headers are never checked with this; they are kept as sent.
public enum HTTPHeaderValidator {
    public enum ValidationError: Equatable, Sendable {
        case emptyName, nameNotToken, nameTooLong
        case valueHasLineBreak, valueNotVisibleASCII, valueTooLong, valueHasOuterWhitespace
    }

    public static let maxNameBytes = 256
    public static let maxValueBytes = 8_192

    /// The first problem, or nil when the field may be sent.
    public static func validate(_ field: HTTPHeaderField) -> ValidationError? {
        // Bytes, not Characters: "\r\n" is one Character in Swift.
        let name = field.name.utf8
        if name.isEmpty { return .emptyName }
        if name.count > maxNameBytes { return .nameTooLong }
        if !name.allSatisfy(HTTP1Syntax.isTokenByte) { return .nameNotToken }
        let value = field.value.utf8
        if value.contains(where: { $0 == 0x0D || $0 == 0x0A }) { return .valueHasLineBreak }
        if !value.allSatisfy({ (0x20...0x7E).contains($0) || $0 == 0x09 }) { return .valueNotVisibleASCII }
        if value.count > maxValueBytes { return .valueTooLong }
        if HTTP1Syntax.trimmed(value).count != value.count { return .valueHasOuterWhitespace }
        return nil
    }
}
