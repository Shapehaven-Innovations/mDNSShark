import Foundation

enum SocketWait {
    /// Waits for `socket` to have something to read, without holding a thread. A blocking `recv` in an async function takes one of
    /// Swift's few shared threads, so a scan of 40 devices stalled the whole app and probes timed out before their answers were read.
    static func readable(_ socket: Int32, timeout: TimeInterval) async -> Bool {
        await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "SocketWait")
            let source = DispatchSource.makeReadSource(fileDescriptor: socket, queue: queue)
            var isReadable = false
            source.setEventHandler {
                isReadable = true
                source.cancel()
            }
            // Resuming only here keeps the caller from closing the socket while the source still watches it.
            source.setCancelHandler { continuation.resume(returning: isReadable) }
            source.activate()
            queue.asyncAfter(deadline: .now() + timeout) { source.cancel() }
        }
    }
}
