pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "X-Security"
include(":app", ":yarax_android")
val yaraXAndroidDir = file("third_party/yarax_android")
check(yaraXAndroidDir.resolve("build.gradle.kts").isFile) {
    "YARA-X Android submodule is missing; run git submodule update --init --recursive."
}
project(":yarax_android").projectDir = yaraXAndroidDir
