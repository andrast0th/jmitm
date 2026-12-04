plugins {
    application
}

group = "jmitm"
version = "0.1.0"

repositories {
    // Behind a corporate network this is usually replaced by an internal
    // mirror (Artifactory/Nexus), e.g. maven { url = uri("https://repo.corp/maven") }
    mavenCentral()
}

dependencies {
    // Only dependency: X.509 certificate generation for the interception CA.
    implementation("org.bouncycastle:bcpkix-jdk18on:1.79")
}

// Compile for Java 17 with whatever JDK >= 17 runs Gradle (no toolchain download).
tasks.withType<JavaCompile>().configureEach {
    options.release.set(17)
    options.encoding = "UTF-8"
}

application {
    mainClass.set("jmitm.Main")
    applicationName = "jmitm"
}

// Single runnable jar: build/libs/jmitm-all.jar
tasks.register<Jar>("fatJar") {
    group = "build"
    description = "Assembles a runnable jar with all dependencies."
    archiveClassifier.set("all")
    archiveVersion.set("")
    manifest { attributes["Main-Class"] = "jmitm.Main" }
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(sourceSets.main.get().output)
    from({
        configurations.runtimeClasspath.get().filter { it.name.endsWith(".jar") }.map { zipTree(it) }
    }) {
        // Signed BouncyCastle jars: drop signatures, otherwise the fat jar fails to load.
        exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/*.EC", "META-INF/versions/**/module-info.class", "module-info.class")
    }
}

tasks.named("build") { dependsOn("fatJar") }
