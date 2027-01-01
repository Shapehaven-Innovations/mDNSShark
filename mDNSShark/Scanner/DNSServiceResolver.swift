//DNSServiceResolver.swift

import Foundation
import os

/// What a resolve said about a service.
public struct DNSResolvedHost: Sendable {
    public let host: String, port: UInt16, txt: Data, interface: String?
}

public typealias DNSResolveCompletion = (DNSResolvedHost?) -> Void

private let dnsLogger = Logger(subsystem: "com.mDNSShark", category: "DNSServiceResolver")

public typealias MyDNSServiceResolveReply = @convention(c) (
    DNSServiceRef?,
    DNSServiceFlags,
    UInt32,
    DNSServiceErrorType,
    UnsafePointer<CChar>?,
    UnsafePointer<CChar>?,
    UInt16,
    UInt16,
    UnsafePointer<UInt8>?,
    UnsafeMutableRawPointer?
) -> Void

private class DNSResolveContext {
    let completion: DNSResolveCompletion
    var hasCompleted = false
    let lock = NSLock()
    
    init(_ completion: @escaping DNSResolveCompletion) {
        self.completion = completion
    }
}

private let dnsServiceResolveCallback: MyDNSServiceResolveReply = {
    sdRef, flags, interfaceIndex, errorCode, fullname, hosttarget, port, txtLen, txtRecord, context in
    
    guard let context = context else { return }
    let dnsContext = Unmanaged<DNSResolveContext>.fromOpaque(context).takeUnretainedValue()
    
    dnsContext.lock.lock()
    if dnsContext.hasCompleted {
        dnsContext.lock.unlock()
        return
    }
    dnsContext.hasCompleted = true
    dnsContext.lock.unlock()
    
    if errorCode == kDNSServiceErr_NoError, let hosttarget = hosttarget {
        let portValue = UInt16(port.bigEndian)
        let host = String(cString: hosttarget)
        var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        let interface = if_indextoname(interfaceIndex, &name).map { String(cString: $0) }
        dnsContext.completion(DNSResolvedHost(host: host, port: portValue, txt: txtRecord.map { Data(bytes: $0, count: Int(txtLen)) } ?? Data(), interface: interface))
    } else {
        dnsLogger.error("DNSServiceResolve callback error: \(errorCode, privacy: .public)")
        dnsContext.completion(nil)
    }
    Unmanaged<DNSResolveContext>.fromOpaque(context).release()
}

private func callDNSServiceResolve(serviceRef: inout DNSServiceRef?,
                                   namePtr: UnsafePointer<CChar>,
                                   typePtr: UnsafePointer<CChar>,
                                   domainPtr: UnsafePointer<CChar>,
                                   context: UnsafeMutableRawPointer?) -> DNSServiceErrorType {
    typealias ResolveFunc = @convention(c) (
        UnsafeMutablePointer<DNSServiceRef?>?,
        UInt32,
        UInt32,
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?,
        MyDNSServiceResolveReply?,
        UnsafeMutableRawPointer?
    ) -> DNSServiceErrorType

    let functionPtr: ResolveFunc = DNSServiceResolve
    let tmpFlags: UInt32 = 0
    let tmpInterfaceIndex: UInt32 = 0

    let ptr = UnsafeMutablePointer<DNSServiceRef?>.allocate(capacity: 1)
    ptr.initialize(to: serviceRef)

    let error: DNSServiceErrorType = functionPtr(ptr,
                                                 tmpFlags,
                                                 tmpInterfaceIndex,
                                                 namePtr,
                                                 typePtr,
                                                 domainPtr,
                                                 dnsServiceResolveCallback,
                                                 context)
    serviceRef = ptr.pointee
    ptr.deinitialize(count: 1)
    ptr.deallocate()

    return error
}

public class DNSServiceResolver {
    public static func resolve(name: String, type: String, domain: String, completion: @escaping DNSResolveCompletion) {
        var serviceRef: DNSServiceRef?
        let context = Unmanaged.passRetained(DNSResolveContext(completion)).toOpaque()

        let result: DNSServiceErrorType = name.withCString { namePtr in
            return type.withCString { typePtr in
                return domain.withCString { domainPtr in
                    return callDNSServiceResolve(serviceRef: &serviceRef,
                                                 namePtr: namePtr,
                                                 typePtr: typePtr,
                                                 domainPtr: domainPtr,
                                                 context: context)
                }
            }
        }

        if result != kDNSServiceErr_NoError {
            dnsLogger.error("DNSServiceResolve error: \(result, privacy: .public) for service \(name, privacy: .public)")
            Unmanaged<DNSResolveContext>.fromOpaque(context).release()
            completion(nil)
            return
        }

        if let serviceRef = serviceRef {
            let fd = DNSServiceRefSockFD(serviceRef)
            if fd != -1 {
                let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: DispatchQueue.global())
                source.setEventHandler {
                    let processResult = DNSServiceProcessResult(serviceRef)
                    if processResult != kDNSServiceErr_NoError {
                        dnsLogger.error("DNSServiceProcessResult error: \(processResult, privacy: .public) for service \(name, privacy: .public)")
                    }
                }
                source.resume()
            } else {
                dnsLogger.error("Failed to get valid file descriptor for DNSServiceRef for service \(name, privacy: .public)")
                completion(nil)
            }
        } else {
            dnsLogger.error("DNSServiceResolve did not return a valid DNSServiceRef for service \(name, privacy: .public)")
            completion(nil)
        }
    }
}

// MARK: - Address lookup on one interface
extension DNSServiceResolver {
    /// One running lookup; every member is used on `queue` only.
    private final class AddressLookup {
        let queue = DispatchQueue(label: "com.mDNSShark.addressLookup")
        var ref: DNSServiceRef?
        var completion: ((String?) -> Void)?

        func finish(_ address: String?) {
            guard let completion else { return }
            self.completion = nil
            if let ref { DNSServiceRefDeallocate(ref) }
            ref = nil
            DispatchQueue.main.async { completion(address) }
        }
    }

    /// The first IPv4 of `host` answered on the given interface that is neither self-assigned nor loopback; nil after `timeout`.
    static func lanIPv4(host: String, interfaceIndex: UInt32, timeout: TimeInterval = 5, completion: @escaping (String?) -> Void) {
        let lookup = AddressLookup()
        lookup.completion = completion
        lookup.queue.async {
            let reply: DNSServiceGetAddrInfoReply = { _, flags, _, error, _, address, _, context in
                guard let context, error == kDNSServiceErr_NoError, flags & kDNSServiceFlagsAdd != 0, let address,
                      Int32(address.pointee.sa_family) == AF_INET else { return }
                let data = Data(bytes: address, count: MemoryLayout<sockaddr_in>.size)
                guard let ip = NetworkScanner.ipAddress(fromSockaddr: data), !ip.hasPrefix("169.254."), !ip.hasPrefix("127.") else { return }
                Unmanaged<AddressLookup>.fromOpaque(context).takeUnretainedValue().finish(ip)
            }
            let error = DNSServiceGetAddrInfo(&lookup.ref, 0, interfaceIndex, DNSServiceProtocol(kDNSServiceProtocol_IPv4), host, reply,
                                              Unmanaged.passUnretained(lookup).toOpaque())
            guard error == kDNSServiceErr_NoError, let ref = lookup.ref,
                  DNSServiceSetDispatchQueue(ref, lookup.queue) == kDNSServiceErr_NoError else {
                dnsLogger.error("Address lookup did not start: \(error, privacy: .public)")
                return lookup.finish(nil)
            }
            // Also keeps the lookup alive until the timeout, past its last callback.
            lookup.queue.asyncAfter(deadline: .now() + timeout) { lookup.finish(nil) }
        }
    }
}
