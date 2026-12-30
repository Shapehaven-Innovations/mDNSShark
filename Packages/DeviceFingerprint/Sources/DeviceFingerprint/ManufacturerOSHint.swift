import Foundation

/// Cheap, curated manufacturer-name -> likely-OS-family inference, shared
/// by `guessFromBanner` (banner-text-derived manufacturer) and `merge()`
/// (any-source-derived manufacturer, including an OUI lookup, which can
/// resolve to any of thousands of unrelated companies: laptops, phones,
/// printers, etc).
///
/// Deliberately scoped to router/AP/NAS/IoT/TV-class vendors only, and safe to
/// call with ANY manufacturer string for exactly that reason: it returns
/// nil for anything not in this curated list rather than guessing at
/// vendors where "embedded Linux" would be a wrong assumption (e.g.
/// "Apple, Inc.", "Dell Inc.", "Samsung Electronics" are all real OUI
/// matches this app can see, and none of them run embedded router
/// firmware). Same "likely", never-certain tier as every other guess in
/// this module.
public func inferredOSFamily(forManufacturer manufacturer: String) -> String? {
    let lower = manufacturer.lowercased()

    if lower.contains("synology") {
        return "DSM (Synology, Linux-based, likely)"
    }
    // The MAC address registry lists MikroTik as "Routerboard.com".
    if lower.contains("mikrotik") || lower.contains("routerboard") {
        return "RouterOS (MikroTik, Linux-based, likely)"
    }
    if lower.contains("espressif") {
        return "ESP-IDF (Espressif, FreeRTOS-based, likely)"
    }
    // Full "lg electronics" match, since a bare "lg" substring hits unrelated vendor names.
    if lower.contains("lg electronics") {
        return "webOS (LG, Linux-based, likely)"
    }

    if lower.contains("clover network") {
        return "Android (Clover, likely)"
    }
    if lower.hasPrefix("nintendo") {
        return "Nintendo system software (likely)"
    }
    if lower.hasPrefix("sony interactive entertainment") {
        return "PlayStation system software (likely)"
    }

    let genericEmbeddedLinuxVendors = [
        "ubiquiti", "linksys", "tp-link", "tplink", "gl.inet", "gl-inet", "netgear", "asus", "amcrest", "dahua", "hikvision"
    ]
    if genericEmbeddedLinuxVendors.contains(where: lower.contains) {
        return "Linux (embedded, likely)"
    }

    return nil
}
