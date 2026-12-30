import Foundation

extension UserDefaults {
    /// Preferences of its own for one test, so a run on a phone never touches the app's real ones.
    static func isolated() -> UserDefaults { UserDefaults(suiteName: "test.\(UUID().uuidString)")! }
}
