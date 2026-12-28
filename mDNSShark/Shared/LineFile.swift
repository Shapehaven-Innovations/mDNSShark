// mDNSShark/Shared/LineFile.swift
import Foundation

/// Reads the capture extension's line files (packets.log, exchanges.log) in pieces, so a large one never sits in memory whole.
enum LineFile {
    /// Calls `line` for every complete line after `offset`, newline included, with its place in the file.
    /// Returns the offset to continue from; an unfinished last line is left for the next call.
    static func read(_ url: URL, from offset: UInt64, chunk: Int = 1 << 20, line: (Data, UInt64) -> Void) -> UInt64 {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return offset }
        defer { try? handle.close() }
        guard (try? handle.seek(toOffset: offset)) != nil else { return offset }
        var consumed = offset
        var rest = Data()
        var isAtEnd = false
        while !isAtEnd {
            autoreleasepool {
                guard let piece = try? handle.read(upToCount: chunk), !piece.isEmpty else { isAtEnd = true; return }
                var start = 0
                // Bytes left from the last piece hold no newline, so only the new ones are searched.
                var searchFrom = rest.count
                rest.append(piece)
                while let end = rest[searchFrom...].firstIndex(of: 10) {
                    line(rest.subdata(in: start..<end + 1), consumed)
                    consumed += UInt64(end + 1 - start)
                    start = end + 1
                    searchFrom = start
                }
                rest = rest.subdata(in: start..<rest.count)
            }
        }
        return consumed
    }
}
