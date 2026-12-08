// swift-tools-version: 6.2

// This manifest exists only to run the tests for the composite signature
// sample. It declares no products: copy the source file into your project
// instead of adding this package as a dependency.

import PackageDescription

let package = Package(
    name: "swift-post-quantum",
    platforms: [.macOS(.v26), .iOS(.v26)],
    targets: [
        .target(name: "CompositeSignatures"),
        .testTarget(
            name: "CompositeSignaturesTests",
            dependencies: ["CompositeSignatures"],
            resources: [.copy("Resources")]
        ),
    ]
)
