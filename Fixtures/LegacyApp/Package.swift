// swift-tools-version: 6.2
// Fixture only: a server-side target pinned to an old swift-nio-ssl.
import PackageDescription

let package = Package(
    name: "LegacyApp",
    platforms: [.iOS(.v17), .macOS(.v14)],
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio-ssl.git", exact: "2.36.0")
    ],
    targets: [
        .executableTarget(name: "LegacyApp", path: "Sources")
    ]
)
