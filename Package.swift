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
            url: "https://github.com/ImanovDev/shar-core/releases/download/v0.2.0/SharCore.xcframework.zip",
            checksum: "20768e7c01522684def5d6857df4391fcefc43d99270bb0a5535b8af5d3ba01d"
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
