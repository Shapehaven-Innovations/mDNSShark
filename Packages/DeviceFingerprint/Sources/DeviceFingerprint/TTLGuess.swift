/// Coarse system family from a received packet's TTL, the weakest signal in the pipeline, so it never overrides a real answer.
/// Only a start value of 64 gives one: small devices also start at 128 and 255, so those say nothing about the system.
public func guessOSFamily(ttl: UInt8) -> String? {
    switch ttl {
    case 50...64: return "Linux/Unix-like (likely)"
    default: return nil
    }
}
