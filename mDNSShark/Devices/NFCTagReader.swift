// mDNSShark/Devices/NFCTagReader.swift
import CoreNFC
import DeviceFingerprint

/// Reads the tag the user holds to the iPhone. It never writes, and the tags stay in memory only.
@MainActor final class NFCTagReader: NSObject, ObservableObject {
    struct Tag: Identifiable, Equatable {
        let id = UUID()
        let readAt = Date()
        var reading: NFCTagReading
    }

    /// Newest first.
    @Published private(set) var tags: [Tag] = []
    /// Why the last scan gave nothing, in the words of iOS.
    @Published private(set) var failure: String?
    @Published private(set) var isScanning = false
    /// Held here because the session keeps only a weak delegate.
    private var session: NFCTagReaderSession?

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
        isScanning = true
        session.begin()
    }

    /// The same tag with the same content moves up instead of getting a second row.
    func add(_ reading: NFCTagReading) {
        tags.removeAll { $0.reading == reading }
        tags.insert(Tag(reading: reading), at: 0)
    }

    private func read(_ found: [NFCTag], in session: NFCTagReaderSession) async {
        guard let tag = found.first else { return }
        var reading = Self.reading(tag)
        if found.count > 1 { reading.more.append(.init("Tags in range", "\(found.count), this is the first")) }
        do {
            try await session.connect(to: tag)
            await Self.readContent(tag, into: &reading)
        } catch {
            reading.more.append(.init("Connection", error.localizedDescription))
        }
        add(reading)
        session.alertMessage = "Tag read."
        session.invalidate()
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
            return NFCTagReading(type: "ISO 7816", id: tag.identifier, more: [.init("Selected application", tag.initialSelectedAID)].filter { !$0.value.isEmpty }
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

    /// A step that fails keeps what was read before it, and says what iOS reported.
    private static func readContent(_ tag: NFCTag, into reading: inout NFCTagReading) async {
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
        }
        switch tag {
        // Last, because a chip without this command ends the connection. It reads, and needs no key.
        case .miFare(let tag) where tag.mifareFamily == .ultralight:
            if let reply = try? await tag.sendMiFareCommand(commandPacket: Data([0x60])), reply.count == 8 { reading.version = reply }
        case .iso15693(let tag):
            guard let info = try? await tag.systemInfo(requestFlags: [.highDataRate]) else { return }
            func add(_ label: String, _ value: Int, _ format: String = "0x%02X") { if value >= 0 { reading.more.append(.init(label, String(format: format, value))) } }
            add("DSFID", info.dataStorageFormatIdentifier)
            add("AFI", info.applicationFamilyIdentifier)
            if info.blockSize > 0, info.totalBlocks > 0 { reading.more.append(.init("Memory", "\(info.totalBlocks) blocks of \(info.blockSize) bytes")) }
            add("IC reference", info.icReference)
        default: break
        }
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
            if (error as? NFCReaderError)?.code != .readerSessionInvalidationErrorUserCanceled { failure = error.localizedDescription }
        }
    }
}
