import java.io.File

buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        classpath("com.android.tools.build:gradle:8.5.2")
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:1.9.24")
    }
}

// The Android wrapper documents these upstream YARA-X DEX patches as a required
// setup step. Apply the pinned patch series non-destructively and idempotently before
// compiling the dependency; never run its Makefile because it resets the nested checkout.
val patchYaraXAndroidSources by tasks.registering {
    val wrapperDir = layout.projectDirectory.dir("third_party/yarax_android").asFile
    val yaraXDir = wrapperDir.resolve("yarax_patches/yara-x")
    val patchDir = wrapperDir.resolve("yarax_patches/patches")

    doLast {
        val patches = patchDir.listFiles()
            ?.filter { it.isFile && it.extension == "patch" }
            ?.sortedBy { it.name }
            .orEmpty()
        if (!yaraXDir.resolve(".git").exists() || patches.isEmpty()) {
            throw GradleException("Pinned YARA-X source/patch submodules are missing; run git submodule update --init --recursive.")
        }

        val patchArguments = patches.map { it.absolutePath }
        fun applyCheck(reverse: Boolean): Int = exec {
            workingDir = yaraXDir
            commandLine(listOf("git", "apply") +
                (if (reverse) listOf("--reverse") else emptyList()) +
                listOf("--check") + patchArguments)
            isIgnoreExitValue = true
            standardOutput = java.io.ByteArrayOutputStream()
            errorOutput = java.io.ByteArrayOutputStream()
        }.exitValue

        when {
            applyCheck(reverse = true) == 0 -> return@doLast // already applied
            applyCheck(reverse = false) != 0 -> throw GradleException(
                "Pinned YARA-X patches are partially applied or no longer match the pinned source; restore the nested submodule."
            )
        }
        exec {
            workingDir = yaraXDir
            commandLine(listOf("git", "apply") + patchArguments)
        }
    }
}

// Apply tracked wrapper patches: max_scan_size JNI, plus Rust-source inputs for
// Gradle's Cargo up-to-date check. Keep every patch idempotent and non-destructive.
val patchYaraXMaxScanSize by tasks.registering {
    dependsOn(patchYaraXAndroidSources)
    val moduleDir = layout.projectDirectory.dir("third_party/yarax_android").asFile
    val patchFiles = listOf(
        layout.projectDirectory.file("third_party/patches/yarax-max-scan-size.patch").asFile,
        layout.projectDirectory.file("third_party/patches/yarax-cargo-inputs.patch").asFile
    )

    doLast {
        if (patchFiles.any { !it.isFile } || !moduleDir.resolve("build.gradle.kts").isFile) {
            throw GradleException("YARA-X wrapper or tracked patches are missing; checkout submodules recursively.")
        }
        fun applyCheck(patch: File, reverse: Boolean): Int = exec {
            workingDir = moduleDir
            commandLine(listOf("git", "apply") +
                (if (reverse) listOf("--reverse") else emptyList()) +
                listOf("--check", patch.absolutePath))
            isIgnoreExitValue = true
            standardOutput = java.io.ByteArrayOutputStream()
            errorOutput = java.io.ByteArrayOutputStream()
        }.exitValue

        for (patch in patchFiles) {
            if (applyCheck(patch, reverse = true) == 0) continue
            if (applyCheck(patch, reverse = false) != 0) {
                throw GradleException("YARA-X wrapper patch ${patch.name} is partially applied or no longer matches; restore the pinned submodule.")
            }
            exec {
                workingDir = moduleDir
                commandLine("git", "apply", patch.absolutePath)
            }
        }
    }
}

// The upstream Android binding compiles its JNI library from Rust as part of the
// Android build, so patch dependencies must precede both javac and Cargo tasks.
project(":yarax_android") {
    tasks.configureEach {
        if (name == "preBuild" || name.startsWith("compile") || name == "cargoNdkBuild") {
            dependsOn(rootProject.tasks.named("patchYaraXMaxScanSize"))
        }
    }
}
