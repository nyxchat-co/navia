// navia-desktop-<version>.jar: the UniFFI Kotlin classes of navia_core and navia_tor
// (uniffi.navia_core, uniffi.navia_tor) compiled for the JVM, and nothing else. The native
// libraries come separately (navia-natives-<os>-<arch>-<version>.zip), and the app brings JNA and
// kotlinx-coroutines as the AAR's users do. scripts/build-for-desktop.sh generates the sources
// and runs this build:
//
//   gradle -p desktop jar -Pnavia.bindings=<dir with uniffi/> -Pnavia.version=<x.y.z>
//
// With -Pnavia.artifact=navia-call the same build makes navia-call-<version>.jar, the classes of
// navia_call (uniffi.navia_call), whose library is navia-call-<os>-<arch>-<version>.zip.

plugins {
    kotlin("jvm") version "2.2.10"
}

val bindings = providers.gradleProperty("navia.bindings")
val naviaVersion = providers.gradleProperty("navia.version").orElse("0.0.0")
val artifact = providers.gradleProperty("navia.artifact").orElse("navia-desktop")

kotlin {
    // Runs on the JetBrains Runtime 21 of the desktop app and on the JDK 17 of CI alike.
    compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    sourceSets.main {
        kotlin.srcDir(bindings)
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    // The versions of the AAR's users (nyx-android) and of android/jvm-tests.
    compileOnly("net.java.dev.jna:jna:5.17.0")
    compileOnly("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
}

tasks.jar {
    archiveFileName.set(naviaVersion.zip(artifact) { version, name -> "$name-$version.jar" })
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    from(layout.projectDirectory.file("../LICENSE")) { into("META-INF") }
    from(layout.projectDirectory.file("../NOTICE")) { into("META-INF") }
    manifest {
        attributes("Implementation-Title" to artifact.get(), "Implementation-Version" to naviaVersion.get())
    }
}
