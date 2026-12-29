// mDNSShark/Requests/RequestStore.swift
import Foundation
import os

/// What the request tester keeps between screens and launches: the request being written and the approved certificates.
@MainActor
final class RequestStore: ObservableObject {
    let trust: TrustStore
    /// Hosts the user already agreed to change data on, for this launch only.
    var confirmation = SendConfirmation()
    /// The request being written, kept when its screen closes.
    @Published private(set) var draft: RequestDraft?

    private let draftURL: URL
    private var draftNeedsSaving = false
    /// False while the file exists but cannot be read, for example because the phone is locked.
    private var isDraftLoaded = false
    private let logger = Logger(subsystem: "com.mDNSShark", category: "RequestStore")

    init(directory: URL = RequestFiles.directory) {
        trust = TrustStore(fileURL: directory.appendingPathComponent("trust.json"))
        draftURL = directory.appendingPathComponent("draft.json")
        loadDraft()
    }

    func setDraft(_ draft: RequestDraft?) {
        guard draft != self.draft else { return }
        self.draft = draft
        draftNeedsSaving = true
        saveDraft()
    }

    /// Call when the scene becomes active.
    func retryPendingWrites() {
        trust.retryPendingWrite()
        // A draft written in the meantime is newer than the file.
        if draftNeedsSaving { saveDraft() } else if !isDraftLoaded { loadDraft() }
    }

    private func loadDraft() {
        switch RequestFiles.read(RequestDraft?.self, from: draftURL) {
        case .value(let stored): draft = stored
        case .missing, .damaged: break
        case .unreadable(let error):
            logger.error("Could not read the draft: \((error as NSError).code, privacy: .public)")
            return
        }
        isDraftLoaded = true
    }

    private func saveDraft() {
        do {
            try RequestFiles.update(draftURL, initial: RequestDraft?.none) { $0 = draft }
            draftNeedsSaving = false
            isDraftLoaded = true
        } catch {
            logger.error("Could not save the draft: \((error as NSError).code, privacy: .public)")
        }
    }
}
