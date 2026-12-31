import Foundation

/// The ending a router or Bonjour adds to a device's name, for example ".lan" in "printer.lan". Settings can leave it out of the lists and the map.
enum NameEnding {
    static let settingKey = "showsNameEndings"
    static let settingDefault = true
    private static let endings = [".local.", ".local", ".lan.", ".lan"]

    static func removed(from name: String) -> String {
        guard let ending = endings.first(where: { name.lowercased().hasSuffix($0) }), name.count > ending.count else { return name }
        return String(name.dropLast(ending.count))
    }
}

extension DiscoveredDevice {
    /// The list name, without its ending when Settings leaves endings out. A name the user typed is never changed.
    func listName(showsEnding: Bool) -> String {
        showsEnding || saved?.name != nil ? listName : NameEnding.removed(from: listName)
    }
}

extension LANRecord {
    func offlineTitle(showsEnding: Bool) -> String {
        let typed = userName?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
        return showsEnding || typed ? offlineTitle : NameEnding.removed(from: offlineTitle)
    }
}
