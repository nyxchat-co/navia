// OkHttp through the navia-tor loopback SOCKS5 listener, with a Dns that throws.
// Needs a running listener and its proxy secret; both come from the environment (see TorSocksOkHttpTest).
plugins {
    kotlin("jvm") version "2.2.10"
}

configurations.all {
    // okhttp 4.12 / okio 3.6 pull kotlin-stdlib-jdk7/8 1.9.10, not in the offline cache; the
    // 2.2.10 stdlib already contains those classes.
    exclude(group = "org.jetbrains.kotlin", module = "kotlin-stdlib-jdk8")
    exclude(group = "org.jetbrains.kotlin", module = "kotlin-stdlib-jdk7")
}

dependencies {
    // nyx-android pins okhttp 5.3.2; its JVM artifact is not in the offline cache, so this
    // test uses the cached 4.12.0 (same SOCKS/Dns code path in RouteSelector).
    testImplementation("com.squareup.okhttp3:okhttp:4.12.0")
    testImplementation("junit:junit:4.13.2")
}

tasks.test {
    useJUnit()
    environment(System.getenv().filterKeys { it.startsWith("T1_") })
    outputs.upToDateWhen { false }
    testLogging {
        events("passed", "failed", "skipped")
        showStandardStreams = true
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
