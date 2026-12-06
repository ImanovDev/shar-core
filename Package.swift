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
            url: "https://github.com/ImanovDev/shar-core/releases/download/v0.1.0/SharCore.xcframework.zip",
            checksum: "c66e1ae70a29ae3a898ca2b9d47aeddfb56aae0d5808889b392b63a390eae42c"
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
