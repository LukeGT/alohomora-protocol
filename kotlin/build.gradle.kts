import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("org.jetbrains.kotlin.jvm") version "2.3.21"
    id("org.jetbrains.kotlin.plugin.serialization") version "2.3.21"
    id("com.squareup.wire") version "7.2.2"
    id("com.diffplug.spotless") version "8.10.0"
}

// What an app that includes this build depends on: com.alohomora:protocol.
group = "com.alohomora"

val root = projectDir.parentFile

wire {
    sourcePath {
        srcDir(root.resolve("schema"))
    }
    kotlin {
        // The options are for the Rust loader and the test data; Load.kt is held to them by the vectors.
        emitDeclaredOptions = false
        emitAppliedOptions = false
    }
}

spotless {
    kotlin {
        target("src/**/*.kt")
        ktlint("1.8.0")
    }
    kotlinGradle {
        ktlint("1.8.0")
    }
}

kotlin {
    compilerOptions {
        allWarningsAsErrors = true
        jvmTarget = JvmTarget.JVM_17
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    testImplementation("com.google.crypto.tink:tink:1.24.0")
    testImplementation("com.squareup.wire:wire-moshi-adapter:7.2.2")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
}

tasks.processResources {
    from(root.resolve("words")) {
        include("*.txt")
        into("com/alohomora/protocol/words")
    }
}

tasks.test {
    listOf("fixtures", "vectors").forEach { name ->
        val directory = root.resolve(name)
        inputs.dir(directory)
        systemProperty("alohomora.$name", directory.path)
    }
    testLogging.showStandardStreams = true
}
