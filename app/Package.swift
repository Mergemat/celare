// swift-tools-version: 6.4
import PackageDescription

let package = Package(
    name: "Celare",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "Celare", path: "Sources/Celare"),
        .testTarget(name: "CelareTests", dependencies: ["Celare"])
    ]
)
