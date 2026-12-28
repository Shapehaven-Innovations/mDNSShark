// swift-tools-version:6.0
import PackageDescription

// Foundation only. Shared by the app and the packet tunnel extension, so it must stay small and never trap on network bytes.

let package = Package(
    name: "HTTPExchange",
    platforms: [.iOS(.v17), .macOS(.v13)],
    products: [
        .library(name: "HTTPExchange", targets: ["HTTPExchange"])
    ],
    targets: [
        .target(name: "HTTPExchange"),
        .testTarget(name: "HTTPExchangeTests", dependencies: ["HTTPExchange"])
    ]
)
