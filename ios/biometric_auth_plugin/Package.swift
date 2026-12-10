// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "biometric_auth_plugin",
    platforms: [
        .iOS(.v15)
    ],
    products: [
        .library(
            name: "biometric-auth-plugin",
            targets: ["biometric_auth_plugin"]
        )
    ],
    dependencies: [
        .package(
            name: "FlutterFramework",
            path: "../FlutterFramework"
        )
    ],
    targets: [
        .target(
            name: "NativeBiometrics",
            path: "Sources/NativeBiometrics",
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("."),
                .headerSearchPath("crypto"),
                .headerSearchPath("controller"),
                .headerSearchPath("bridge"),
                .headerSearchPath("operations")
            ],
            linkerSettings: [
                .linkedFramework("Foundation"),
                .linkedFramework("Security"),
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("UIKit")
            ]
        ),
        .target(
            name: "biometric_auth_plugin",
            dependencies: [
                "NativeBiometrics",
                .product(
                    name: "FlutterFramework",
                    package: "FlutterFramework"
                )
            ],
            path: "Sources/biometric_auth_plugin"
        )
    ]
)
