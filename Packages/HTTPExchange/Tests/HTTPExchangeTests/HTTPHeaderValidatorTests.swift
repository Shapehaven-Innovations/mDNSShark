import Foundation
import HTTPExchange
import Testing

@Suite struct HTTPHeaderValidatorTests {
    private func validate(_ name: String, _ value: String = "v") -> HTTPHeaderValidator.ValidationError? {
        HTTPHeaderValidator.validate(HTTPHeaderField(name: name, value: value))
    }

    @Test func acceptsTokenNames() {
        #expect(validate("X-Trace") == nil)
        #expect(validate("AZaz09!#$%&'*+-.^_`|~") == nil)
        #expect(validate(String(repeating: "a", count: 256)) == nil)
    }

    @Test func rejectsBadNames() {
        #expect(validate("") == .emptyName)
        for name in ["X Trace", "X:Trace", "X\r\nY", "é", "a\"", "(a)", "a\u{0}"] { #expect(validate(name) == .nameNotToken) }
        #expect(validate(String(repeating: "a", count: 257)) == .nameTooLong)
    }

    @Test func acceptsVisibleASCIIWithInnerBlanks() {
        for value in ["", "a b\tc", "~!", String(repeating: "a", count: 8_192)] { #expect(validate("A", value) == nil) }
    }

    @Test func rejectsBadValues() {
        for value in ["a\r\nX-Injected: 1", "a\n", "\ra"] { #expect(validate("A", value) == .valueHasLineBreak) }
        for value in ["é", "a\u{0}b", "\u{7F}", "a\u{1B}[0m"] { #expect(validate("A", value) == .valueNotVisibleASCII) }
        for value in [" a", "a ", "\ta", "a\t", " "] { #expect(validate("A", value) == .valueHasOuterWhitespace) }
        #expect(validate("A", String(repeating: "a", count: 8_193)) == .valueTooLong)
    }
}
