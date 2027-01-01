import AVFAudio
import GameController

extension SystemConnection {
    /// Reads the current audio route and the list of controllers. Nothing is activated or changed, and no permission is needed.
    @MainActor static func current() -> [SystemConnection] {
        let route = AVAudioSession.sharedInstance().currentRoute
        return (route.outputs + route.inputs).compactMap { audio(port: $0.portType, name: $0.portName, uid: $0.uid) }
            + GCController.controllers().compactMap { controller(vendorName: $0.vendorName, category: $0.productCategory) }
    }

    /// Nil for a port that is not Bluetooth.
    static func audio(port: AVAudioSession.Port, name: String, uid: String) -> SystemConnection? {
        let profiles: [AVAudioSession.Port: String] = [.bluetoothA2DP: "A2DP", .bluetoothHFP: "HFP", .bluetoothLE: "LE Audio"]
        return profiles[port].map { SystemConnection(kind: .audio, name: name, uid: uid, portType: $0) }
    }

    static func controller(vendorName: String?, category: String) -> SystemConnection {
        SystemConnection(kind: .controller, name: vendorName ?? category, vendorName: vendorName, productCategory: category)
    }
}
