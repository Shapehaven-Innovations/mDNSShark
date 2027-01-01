// mDNSShark/Devices/NFCTagReader.swift
import CoreNFC
import DeviceFingerprint

/// Reads the tag the user holds to the iPhone. It never writes, and the tags stay in memory only.
@MainActor final class NFCTagReader: NSObject, ObservableObject {
    struct Tag: Identifiable, Equatable {
        var id = UUID()
        let readAt = Date()
        var reading: NFCTagReading
        /// False when the tag was moved away before everything was read.
        var isComplete = true
    }

    /// Newest first.
    @Published private(set) var tags: [Tag] = []
    /// Why the last scan gave nothing, in the words of iOS.
    @Published private(set) var failure: String?
    @Published private(set) var isScanning = false
    /// Held here because the session keeps only a weak delegate.
    private var session: NFCTagReaderSession?
    /// Set when the reader ends the session, so that its end is not shown as a failure.
    private var isDone = false

    static let tooEarly = "The tag was moved away before it was read. Try again."
    static let prompt = "Hold the top of the iPhone to the tag."

    func scan() {
        guard session == nil else { return }
        failure = nil
        guard let session = NFCTagReaderSession(pollingOption: [.iso14443, .iso15693, .iso18092], delegate: self, queue: .main) else {
            failure = "NFC is not available."
            return
        }
        session.alertMessage = Self.prompt
        self.session = session
        isDone = false
        isScanning = true
        session.begin()
    }

    /// The same tag with the same content moves up, and a full read replaces a partial one. The row keeps its identity, so its open page stays.
    func add(_ reading: NFCTagReading, isComplete: Bool = true) {
        func isSameTag(_ tag: Tag) -> Bool { !reading.id.isEmpty && tag.reading.id == reading.id }
        // A partial read says nothing new about a tag that is listed in full.
        if !isComplete, tags.contains(where: { $0.isComplete && isSameTag($0) }) { return }
        let old = tags.firstIndex { $0.reading == reading || !$0.isComplete && isSameTag($0) }.map { tags.remove(at: $0) }
        tags.insert(Tag(id: old?.id ?? UUID(), reading: reading, isComplete: isComplete), at: 0)
    }

    private func read(_ found: [NFCTag], in session: NFCTagReaderSession) async {
        guard let tag = found.first else { return }
        var reading = Self.reading(tag)
        if found.count > 1 { reading.more.append(.init("Tags in range", "\(found.count), this is the first")) }
        var failed: NFCReaderError.Code?
        do {
            try await session.connect(to: tag)
            failed = await Self.readContent(tag, into: &reading)
        } catch {
            reading.more.append(.init("Connection", error.localizedDescription))
            failed = (error as? NFCReaderError)?.code ?? .readerTransceiveErrorTagNotConnected
        }
        // Cancelled, or the app left the screen, while the tag was read.
        guard session === self.session, failed != .readerTransceiveErrorSessionInvalidated else { return }
        isDone = true
        add(reading, isComplete: failed == nil)
        if failed == nil {
            session.alertMessage = "Tag read."
            session.invalidate()
        } else {
            session.invalidate(errorMessage: Self.tooEarly)
        }
    }

    /// The codes that mean the tag or the session is gone, not that the tag answered with an error.
    private static func lost(_ error: any Error) -> NFCReaderError.Code? {
        guard let code = (error as? NFCReaderError)?.code else { return nil }
        let gone: [NFCReaderError.Code] = [.readerTransceiveErrorTagConnectionLost, .readerTransceiveErrorRetryExceeded,
                                           .readerTransceiveErrorSessionInvalidated, .readerTransceiveErrorTagNotConnected]
        return gone.contains(code) ? code : nil
    }

    /// What iOS knows without asking the tag.
    private static func reading(_ tag: NFCTag) -> NFCTagReading {
        switch tag {
        case .miFare(let tag):
            let family = switch tag.mifareFamily {
            case .ultralight: "MIFARE Ultralight or NTAG"
            case .plus: "MIFARE Plus"
            case .desfire: "MIFARE DESFire"
            default: "ISO 14443 Type A"
            }
            return NFCTagReading(type: family, id: tag.identifier, more: bytes("Historical bytes", tag.historicalBytes))
        case .iso7816(let tag):
            // Only Type B cards have application data; their ID is a PUPI, which follows other rules.
            return NFCTagReading(type: "ISO 7816", id: tag.identifier, idLabel: tag.applicationData == nil ? "ID" : "PUPI", more: [.init("Selected application", tag.initialSelectedAID)].filter { !$0.value.isEmpty }
                + bytes("Historical bytes", tag.historicalBytes) + bytes("Application data", tag.applicationData))
        case .iso15693(let tag):
            return NFCTagReading(type: "ISO 15693", id: tag.identifier, makerCode: tag.icManufacturerCode, more: bytes("Serial", tag.icSerialNumber))
        case .feliCa(let tag):
            return NFCTagReading(type: "FeliCa", id: tag.currentIDm, idLabel: "IDm", more: bytes("System code", tag.currentSystemCode))
        @unknown default:
            return NFCTagReading(type: "Unknown", id: Data())
        }
    }

    private static func bytes(_ label: String, _ data: Data?) -> [NFCRecord.Line] {
        guard let data, !data.isEmpty else { return [] }
        return [.init(label, HexFormatting.hex(data))]
    }

    /// A step that fails keeps what was read before it, and says what iOS reported. Returns the error when the tag was lost.
    private static func readContent(_ tag: NFCTag, into reading: inout NFCTagReading) async -> NFCReaderError.Code? {
        do {
            let (status, capacity) = try await ndefTag(tag)?.queryNDEFStatus() ?? (.notSupported, 0)
            switch status {
            case .readOnly: reading.ndef = .readOnly(capacity: capacity)
            case .readWrite: reading.ndef = .writable(capacity: capacity)
            default: reading.ndef = .notSupported
            }
            if status != .notSupported, let message = try await ndefTag(tag)?.readNDEF() {
                reading.records = message.records.map { NFCRecord(format: $0.typeNameFormat.rawValue, type: $0.type, id: $0.identifier, payload: $0.payload) }
            }
        } catch let error as NFCReaderError where error.code == .ndefReaderSessionErrorZeroLengthMessage {
            // An empty tag: no records.
        } catch {
            reading.more.append(.init("NDEF error", error.localizedDescription))
            if let code = lost(error) { return code }
        }
        switch tag {
        // Last, because a chip without this command ends the connection. It reads, and needs no key.
        case .miFare(let tag) where tag.mifareFamily == .ultralight:
            if let reply = try? await tag.sendMiFareCommand(commandPacket: Data([0x60])), reply.count == 8 { reading.version = reply }
        case .iso15693(let tag):
            guard let info = try? await tag.systemInfo(requestFlags: [.highDataRate]) else { return nil }
            func add(_ label: String, _ value: Int, _ format: String = "0x%02X") { if value >= 0 { reading.more.append(.init(label, String(format: format, value))) } }
            add("DSFID", info.dataStorageFormatIdentifier)
            add("AFI", info.applicationFamilyIdentifier)
            if info.blockSize > 0, info.totalBlocks > 0 { reading.more.append(.init("Memory", "\(info.totalBlocks) blocks of \(info.blockSize) bytes")) }
            add("IC reference", info.icReference)
        default: break
        }
        return nil
    }

    private static func ndefTag(_ tag: NFCTag) -> NFCNDEFTag? {
        switch tag {
        case .miFare(let tag): tag
        case .iso7816(let tag): tag
        case .iso15693(let tag): tag
        case .feliCa(let tag): tag
        @unknown default: nil
        }
    }
}

// The session was given the main queue.
extension NFCTagReader: NFCTagReaderSessionDelegate {
    nonisolated func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {}

    nonisolated func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        MainActor.assumeIsolated { _ = Task { await read(tags, in: session) } }
    }

    nonisolated func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: any Error) {
        MainActor.assumeIsolated {
            // A late message of an earlier session must not end the running one.
            guard session === self.session else { return }
            self.session = nil
            isScanning = false
            if !isDone, (error as? NFCReaderError)?.code != .readerSessionInvalidationErrorUserCanceled { failure = error.localizedDescription }
        }
    }
}
