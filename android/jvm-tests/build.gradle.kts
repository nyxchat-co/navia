import java.io.ByteArrayOutputStream
import java.util.Base64

// Runs the UniFFI-generated Kotlin bindings of navia-core on the host JVM. The AAR is built by
// ../build.gradle.kts for Android ABIs only, so the Kotlin side of the bindings (the JNA
// marshalling of ByteArray and ByteArray?, the flat-error lift into RatchetException) has no
// other test. The bindings come from the same uniffi-bindgen call as scripts/build-for-android.sh,
// run against the host build of libnavia_core.
//
// With -Pnavia.desktopJar=<navia-desktop-x.y.z.jar> and -Pnavia.natives=<dir with the navia_core and
// navia_tor libraries> it runs the same tests against the released desktop jar and the natives of
// navia-natives-<os>-<arch>-<version>.zip instead, and builds nothing (CI, desktop-tests).

plugins {
    kotlin("jvm") version "2.2.10"
    application
}

application {
    // tests/interop/build.sh installs this as the Kotlin driver of the cross-runtime check
    mainClass.set("com.nyx.navia.interop.InteropDriverKt")
}

val rustDir = layout.projectDirectory.dir("../../rust").asFile
// cargo's own default unless CARGO_TARGET_DIR moves it
val cargoTarget = System.getenv("CARGO_TARGET_DIR")?.let(::File) ?: rustDir.resolve("target")
val hostOs = System.getProperty("os.name").lowercase()
val hostLibrary = cargoTarget.resolve("debug").resolve(
    when {
        "mac" in hostOs -> "libnavia_core.dylib"
        "windows" in hostOs -> "navia_core.dll"
        else -> "libnavia_core.so"
    }
)
val bindingsDir = layout.buildDirectory.dir("generated/uniffi").get().asFile
val vectorFile = rustDir.resolve("navia-ratchet/tests/vectors/ratchet-v3.json")

val desktopJar = providers.gradleProperty("navia.desktopJar").orNull
val desktopNatives = providers.gradleProperty("navia.natives").orNull
require((desktopJar == null) == (desktopNatives == null)) { "navia.desktopJar and navia.natives go together" }

val buildHostLibrary by tasks.registering(Exec::class) {
    enabled = desktopJar == null
    workingDir = rustDir
    commandLine("cargo", "build", "--locked", "-p", "navia-core")
}

val generateBindings by tasks.registering(Exec::class) {
    enabled = desktopJar == null
    dependsOn(buildHostLibrary)
    workingDir = rustDir.resolve("navia-core")
    commandLine(
        "cargo", "run", "--locked", "--features", "cli", "--bin", "uniffi-bindgen",
        "generate", "--library", hostLibrary.path, "--language", "kotlin", "--out-dir", bindingsDir.path,
    )
}

kotlin {
    sourceSets.main {
        if (desktopJar == null) kotlin.srcDir(files(bindingsDir).builtBy(generateBindings))
    }
    // The navia_tor bindings exist only in the desktop jar; the source build generates navia_core's.
    if (desktopJar != null) sourceSets.test { kotlin.srcDir("src/desktopTest/kotlin") }
}

dependencies {
    // The jar of the JNA the AAR takes as @aar: same version, host natives included.
    implementation("net.java.dev.jna:jna:5.17.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")

    testImplementation("junit:junit:4.13.2")
    implementation("org.json:json:20251224")
    if (desktopJar != null) implementation(files(desktopJar))
}

tasks.test {
    useJUnit()
    dependsOn(buildHostLibrary)
    systemProperty("jna.library.path", desktopNatives ?: hostLibrary.parent)
    systemProperty("ratchet.vectors", vectorFile.path)
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

// The interop driver (tests/interop) answers a handshake script on the same libraries: a cheap
// check that the installed driver starts and loads the natives, on every OS of CI.
val interopSmoke by tasks.registering(JavaExec::class) {
    dependsOn(buildHostLibrary)
    val output = ByteArrayOutputStream()
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("com.nyx.navia.interop.InteropDriverKt")
    jvmArgs("-Djna.library.path=${desktopNatives ?: hostLibrary.parent}")
    val key = Base64.getEncoder().encodeToString(ByteArray(32) { it.toByte() })
    standardInput = """{"op":"new","key":"$key"}
{"op":"account"}
{"op":"bundle"}
""".byteInputStream()
    standardOutput = output
    doLast {
        val lines = output.toString().trim().lines()
        check(lines.size == 3 && lines.none { "error" in it } && "\"otk\"" in lines[2]) {
            "unexpected interop driver output: $lines"
        }
    }
}
