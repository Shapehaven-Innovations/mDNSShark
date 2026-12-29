// mDNSShark/Analysis/SiteStore.swift
import Foundation

/// The current capture's sites from sites.json, which the tunnel replaces every two seconds.
@MainActor
final class SiteStore: ObservableObject {
    @Published private(set) var snapshot: SiteSnapshot?

    private let fileURL: URL
    private var lastRead: Data?
    /// Changes on `clear`, so a read started before it never publishes.
    private var generation = 0

    init(container: URL) { fileURL = SiteSnapshot.fileURL(in: container) }

    func clear() {
        generation += 1
        lastRead = nil
        snapshot = nil
    }

    /// Reads the file again when it changed. Keeps the last list when the file is missing or cannot be read.
    func readNew() async {
        let url = fileURL, started = generation, last = lastRead
        let new = await Task.detached(priority: .userInitiated) { () -> (Data, SiteSnapshot)? in
            guard let data = try? Data(contentsOf: url), data != last,
                  let snapshot = try? JSONDecoder().decode(SiteSnapshot.self, from: data),
                  snapshot.schemaVersion <= SiteSnapshot.currentSchema else { return nil }
            return (data, snapshot)
        }.value
        guard started == generation, let new else { return }
        (lastRead, snapshot) = new
    }
}
