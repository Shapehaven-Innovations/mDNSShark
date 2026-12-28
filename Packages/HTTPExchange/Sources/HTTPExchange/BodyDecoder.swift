import Compression
import Foundation

/// Undoes a Content-Encoding for display. Pure, and never trusts the bytes: a small body can expand a thousandfold.
public enum BodyDecoder {
    public static let outputLimit = 4 << 20

    /// The encodings of a header value such as "gzip, br", without "identity".
    public static func encodings(_ header: String?) -> [String] {
        (header ?? "").lowercased().split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && $0 != "identity" }
    }

    /// Nil for an unknown encoding or damaged data. With `isCut` the readable start of a body that was cut is enough.
    public static func decode(_ body: Data, encoding: String?, isCut: Bool = false, limit: Int = outputLimit) -> Data? {
        // The last encoding listed was applied last.
        encodings(encoding).reversed().reduce(Data?(Data(body))) { data, name in
            guard let data else { return nil }
            switch name {
            case "gzip", "x-gzip":
                return gzipPayload(data).flatMap { inflate($0, COMPRESSION_ZLIB, isCut: isCut, limit: limit) }
            case "deflate":
                // Servers send both zlib and bare deflate under this name.
                if data.count > 2, data[0] & 0x0F == 8, (Int(data[0]) << 8 | Int(data[1])) % 31 == 0,
                   let text = inflate(data.subdata(in: 2..<data.count), COMPRESSION_ZLIB, isCut: isCut, limit: limit) { return text }
                return inflate(data, COMPRESSION_ZLIB, isCut: isCut, limit: limit)
            case "br":
                return inflate(data, COMPRESSION_BROTLI, isCut: isCut, limit: limit)
            default:
                return nil
            }
        }
    }

    /// The deflate stream after an RFC 1952 header.
    private static func gzipPayload(_ data: Data) -> Data? {
        guard data.count > 10, data[0] == 0x1F, data[1] == 0x8B, data[2] == 8 else { return nil }
        let flags = data[3]
        var at = 10
        if flags & 4 != 0 {
            guard at + 2 <= data.count else { return nil }
            at += 2 + Int(data[at]) + Int(data[at + 1]) << 8
        }
        for flag: UInt8 in [8, 16] where flags & flag != 0 {
            guard at < data.count, let end = data[at...].firstIndex(of: 0) else { return nil }
            at = end + 1
        }
        if flags & 2 != 0 { at += 2 }
        return at < data.count ? data.subdata(in: at..<data.count) : nil
    }

    private static func inflate(_ input: Data, _ algorithm: compression_algorithm, isCut: Bool, limit: Int) -> Data? {
        guard !input.isEmpty else { return nil }
        let stream = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
        defer { stream.deallocate() }
        guard compression_stream_init(stream, COMPRESSION_STREAM_DECODE, algorithm) == COMPRESSION_STATUS_OK else { return nil }
        defer { compression_stream_destroy(stream) }
        let size = 65_536
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: size)
        defer { buffer.deallocate() }
        return input.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Data? in
            guard let source = raw.bindMemory(to: UInt8.self).baseAddress else { return nil }
            stream.pointee.src_ptr = source
            stream.pointee.src_size = input.count
            var output = Data()
            while true {
                stream.pointee.dst_ptr = buffer
                stream.pointee.dst_size = size
                let left = stream.pointee.src_size
                let status = compression_stream_process(stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                let made = size - stream.pointee.dst_size
                output.append(buffer, count: made)
                if status == COMPRESSION_STATUS_END { return output }
                if output.count >= limit { return output }
                // An error, or no progress because the input ends too early.
                if status != COMPRESSION_STATUS_OK || (made == 0 && stream.pointee.src_size == left) {
                    return isCut && !output.isEmpty ? output : nil
                }
            }
        }
    }
}
