plugins {
    application
}

version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(25)
    }
}

application {
    mainClass = "io.github.ricgeek.dlmscrypto.DlmsCli"
}

tasks.named<Jar>("jar") {
    archiveBaseName.set("dlms-crypto-tool-java")
    manifest {
        attributes["Main-Class"] = application.mainClass.get()
    }
}

tasks.named<Test>("test") {
    useJUnitPlatform()
}