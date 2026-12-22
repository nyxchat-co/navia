plugins {
    id("com.android.library") version "8.12.0"
    id("org.jetbrains.kotlin.android") version "2.1.20"
    id("maven-publish")
}

android {
    namespace = "com.nyx.navia"
    compileSdk = 36

    defaultConfig {
        minSdk = 23

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    lint {
        baseline = file("lint-baseline.xml")
        checkReleaseBuilds = false
        abortOnError = false
    }

    // Ensure 16KB alignment for native libraries
    packaging {
        jniLibs {
            useLegacyPackaging = false
            keepDebugSymbols += "**/*.so"
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
        dex {
            useLegacyPackaging = false
        }
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

dependencies {
    // JNA for UniFFI - matching nyx-android version
    implementation("net.java.dev.jna:jna:5.17.0@aar")

    // Kotlin - matching nyx-android versions
    implementation("org.jetbrains.kotlin:kotlin-stdlib:2.1.20")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
}

// Task to build Rust libraries before Android build
tasks.register<Exec>("buildRustLibraries") {
    workingDir = file("../scripts")
    commandLine("bash", "build-for-android.sh", "--release", "--package")

    // Make output directories exist
    val jniLibsDir = layout.projectDirectory.dir("src/main/jniLibs")
    val javaDir = layout.projectDirectory.dir("src/main/java")

    doFirst {
        jniLibsDir.asFile.mkdirs()
        javaDir.asFile.mkdirs()
    }
}

// navia-tor (Arti, anonymous whistles): libnavia_tor.so for the same ABIs, into the same jniLibs,
// and the Kotlin bindings (uniffi.navia_tor) next to navia-core's. The script fails the build when
// a library is not 16 KB aligned, is not stripped or is over its size budget.
tasks.register<Exec>("buildTorLibraries") {
    workingDir = file("../scripts")
    commandLine("bash", "build-tor-for-android.sh")
}

// Ensure Rust is built before packaging
tasks.preBuild {
    dependsOn("buildRustLibraries", "buildTorLibraries")
}

// Publishing configuration: releases ship as GitHub Release assets, local builds use the LocalDir repository
afterEvaluate {
    publishing {
        publications {
            register<MavenPublication>("release") {
                groupId = "com.nyx"
                artifactId = "navia"
                version = project.findProperty("VERSION_NAME") as String? ?: "1.0.0"

                from(components["release"])

                pom {
                    name.set("Navia")
                    description.set("DIDComm library for Nyx")
                    url.set("https://github.com/nyxchat-co/navia")

                    licenses {
                        license {
                            name.set("AGPL-3.0-only")
                            url.set("https://www.gnu.org/licenses/agpl-3.0.txt")
                        }
                    }

                    developers {
                        developer {
                            id.set("nyx-team")
                            name.set("Nyx Development Team")
                        }
                    }

                    scm {
                        connection.set("scm:git:git://github.com/nyxchat-co/navia.git")
                        developerConnection.set("scm:git:ssh://github.com/nyxchat-co/navia.git")
                        url.set("https://github.com/nyxchat-co/navia")
                    }
                }
            }

            // go-pt's navia-pt.aar (scripts/build-pt-android.sh, gomobile bind), published as it is.
            // It is not part of the navia AAR: the native library is always libgojni.so, so an app
            // can hold one gomobile library, and a consumer that does not need pluggable transports
            // does not take it. The AAR has no dependencies, so the POM lists none. Publishing
            // fails when the file is missing.
            register<MavenPublication>("pt") {
                groupId = "com.nyx"
                artifactId = "navia-pt"
                version = project.findProperty("VERSION_NAME") as String? ?: "1.0.0"

                artifact(layout.projectDirectory.file("../go-pt/build/android/navia-pt.aar")) {
                    extension = "aar"
                }

                pom {
                    name.set("Navia PT")
                    description.set("Snowflake and webtunnel pluggable transports for navia-tor")
                    url.set("https://github.com/nyxchat-co/navia")
                    packaging = "aar"

                    licenses {
                        license {
                            name.set("AGPL-3.0-only")
                            url.set("https://www.gnu.org/licenses/agpl-3.0.txt")
                        }
                    }

                    developers {
                        developer {
                            id.set("nyx-team")
                            name.set("Nyx Development Team")
                        }
                    }

                    scm {
                        connection.set("scm:git:git://github.com/nyxchat-co/navia.git")
                        developerConnection.set("scm:git:ssh://github.com/nyxchat-co/navia.git")
                        url.set("https://github.com/nyxchat-co/navia")
                    }
                }
            }
        }

        repositories {
            // Local builds: ./gradlew publishAllPublicationsToLocalDirRepository, then -PnaviaRepo=<this dir> in the app.
            maven {
                name = "LocalDir"
                url = uri(layout.buildDirectory.dir("repo"))
            }
        }
    }
}
