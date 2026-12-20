// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SharCore",
    platforms: [
        .iOS(.v17),
        .macOS("15.0"),
    ],
    products: [
        .library(
            name: "SharCore",
            targets: ["SharCoreLink"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "SharCore",
            url: "https://github.com/ImanovDev/shar-core/releases/download/v0.3.0/SharCore.xcframework.zip",
            checksum: "ae7361bfbed42bd83d8269ecd0897ce413d5b9ba2ffcbeacc63932db457d52d1"
        ),
        .target(
            name: "SharCoreLink",
            dependencies: ["SharCore"],
            path: "spm/SharCoreLink",
            linkerSettings: [
                .linkedLibrary("c++"),
                .linkedLibrary("resolv"),
            ]
        ),
    ]
)
