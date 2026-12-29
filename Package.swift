// swift-tools-version: 6.0

// Navia for iOS: the UniFFI Swift bindings (target Navia) over the static
// navia_coreFFI.xcframework of the Rust library, and, beside it, NaviaTor
// (anonymous whistles): the Swift bindings of navia-tor over the dynamic
// navia_torFFI.xcframework.
//
// The XCFrameworks are build outputs: run scripts/build-xcframework.sh and
// scripts/build-tor-xcframework.sh first, since SwiftPM needs both binary
// targets present to load this manifest. They build
// ios/build/navia_coreFFI.xcframework and ios/build/navia_torFFI.xcframework
// and regenerate ios/Navia/Generated and ios/NaviaTor/Generated from the same
// builds, so the bindings' API checksums match the binaries. This manifest is
// for local path use, such as `.package(path: "../navia")` or ios/SPMSmoke; a
// git dependency on this repository finds no XCFramework.

import PackageDescription

let package = Package(
    name: "Navia",
    platforms: [
        // Keep in step with IPHONEOS_DEPLOYMENT_TARGET in scripts/build-xcframework.sh.
        .iOS(.v17),
    ],
    products: [
        .library(name: "Navia", targets: ["Navia"]),
        .library(name: "NaviaTor", targets: ["NaviaTor"]),
    ],
    targets: [
        .binaryTarget(
            name: "navia_coreFFI",
            path: "ios/build/navia_coreFFI.xcframework"
        ),
        .target(
            name: "Navia",
            dependencies: ["navia_coreFFI"],
            path: "ios/Navia/Generated",
            // The XCFramework carries the header and the module map; these are
            // the committed copies scripts/check-swift-bindings.sh compares.
            exclude: ["navia_coreFFI.h", "module.modulemap"],
            // The native-static-libs rustc reports for libnavia_core.a, less
            // libSystem, libc and libm, which every link gets. The archive
            // references no C++, libresolv or SystemConfiguration symbols.
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("CoreFoundation"),
                .linkedLibrary("iconv"),
            ]
        ),
        // navia-tor is a dynamic framework: Xcode embeds it in an app that depends
        // on NaviaTor. It links only system libraries itself, so there are no
        // linkerSettings.
        .binaryTarget(
            name: "navia_torFFI",
            path: "ios/build/navia_torFFI.xcframework"
        ),
        .target(
            name: "NaviaTor",
            dependencies: ["navia_torFFI"],
            path: "ios/NaviaTor/Generated",
            // The XCFramework carries the header and the module map; these are
            // the committed copies scripts/check-swift-bindings.sh compares.
            exclude: ["navia_torFFI.h", "module.modulemap"]
        ),
    ],
    // UniFFI 0.28's generated Swift is not concurrency-clean under the Swift 6
    // language mode. Swift 6 apps import it with `@preconcurrency import Navia`.
    swiftLanguageModes: [.v5]
)
