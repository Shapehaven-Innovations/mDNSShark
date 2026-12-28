import Foundation
import Testing
@testable import HTTPExchange

@Suite("Content-Encoding is undone for display")
struct BodyDecoderTests {
    private let text = String(repeating: #"{"status":"ok","items":[1,2,3]} "#, count: 40)

    private func deflated() throws -> Data { try (Data(text.utf8) as NSData).compressed(using: .zlib) as Data }

    private func gzip(_ deflate: Data, flags: UInt8 = 0, extra: Data = Data()) -> Data {
        Data([0x1F, 0x8B, 8, flags, 0, 0, 0, 0, 0, 3]) + extra + deflate + Data(repeating: 0, count: 8)
    }

    @Test func gzipWithFilenameFieldDecodes() throws {
        let plain = gzip(try deflated())
        let named = gzip(try deflated(), flags: 4 | 8 | 16 | 2, extra: Data([2, 0, 9, 9]) + Data("a.json\0note\0".utf8) + Data([1, 2]))
        #expect(BodyDecoder.decode(plain, encoding: "gzip") == Data(text.utf8))
        #expect(BodyDecoder.decode(named, encoding: "GZIP") == Data(text.utf8))
        #expect(BodyDecoder.decode(offsetSlice(plain), encoding: "gzip") == Data(text.utf8))
    }

    @Test func zlibDeflateDecodes() throws {
        #expect(BodyDecoder.decode(Data([0x78, 0x9C]) + (try deflated()) + Data(count: 4), encoding: "deflate") == Data(text.utf8))
    }

    @Test func rawDeflateDecodes() throws {
        #expect(BodyDecoder.decode(try deflated(), encoding: "deflate") == Data(text.utf8))
    }

    @Test func brotliDecodes() throws {
        // "hello" as an uncompressed brotli metablock.
        let body = Data([0x0B, 0x02, 0x80]) + Data("hello".utf8) + Data([0x03])
        #expect(BodyDecoder.decode(body, encoding: "br") == Data("hello".utf8))
    }

    @Test func badDataGivesNil() throws {
        for encoding in ["gzip", "br", "zstd"] {
            #expect(BodyDecoder.decode(Data("not compressed at all".utf8), encoding: encoding) == nil)
            #expect(BodyDecoder.decode(Data(), encoding: encoding) == nil)
        }
        #expect(BodyDecoder.decode(gzip(Data(), flags: 4, extra: Data([255, 255])), encoding: "gzip") == nil)
    }

    @Test func cutBodyGivesItsStart() throws {
        let cut = gzip(try deflated()).prefix(40)
        #expect(BodyDecoder.decode(cut, encoding: "gzip") == nil)
        let start = try #require(BodyDecoder.decode(cut, encoding: "gzip", isCut: true))
        #expect(!start.isEmpty && Data(text.utf8).starts(with: start))
    }

    @Test func outputStopsNearTheLimit() throws {
        let bomb = try (Data(count: 5_000_000) as NSData).compressed(using: .zlib) as Data
        let output = try #require(BodyDecoder.decode(bomb, encoding: "deflate", limit: 100_000))
        #expect(output.count < 200_000)
    }

    @Test func noEncodingReturnsTheBody() {
        #expect(BodyDecoder.decode(Data("a".utf8), encoding: nil) == Data("a".utf8))
        #expect(BodyDecoder.decode(Data("a".utf8), encoding: "identity") == Data("a".utf8))
    }
}
