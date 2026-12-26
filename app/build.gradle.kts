import java.security.MessageDigest

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "au.webaegis.mobile"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "au.webaegis.mobile"
        minSdk = 28
        targetSdk = 28
        versionCode = 2
        versionName = "1.4.0"
        ndk { abiFilters += "arm64-v8a" }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions { jvmTarget = "17" }

    packaging {
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols += "**/libproot_loader.so"
        }
    }

    val systemAssets = layout.buildDirectory.dir("generated/system-assets")
    val copyCheck = tasks.register<Copy>("copyCheckScript") {
        from("../rootfs/check.sh")
        into(systemAssets.map { it.dir("system") })
    }
    sourceSets["main"].assets.srcDir(systemAssets)

    val rootfsArchive = file("../out/rootfs.tar.gz")
    val rootfsAssets = layout.buildDirectory.dir("generated/rootfs-assets")
    val bundleRootfs = tasks.register("bundleRootfs") {
        inputs.files(rootfsArchive)
        outputs.dir(rootfsAssets)
        doLast {
            require(rootfsArchive.isFile) { "Run rootfs/build-rootfs.sh first: ${rootfsArchive.path} is missing" }
            val target = rootfsAssets.get().dir("system").asFile.apply { mkdirs() }
            val digest = MessageDigest.getInstance("SHA-256")
            rootfsArchive.inputStream().use { input ->
                target.resolve("rootfs.bin").outputStream().use { output ->
                    val buffer = ByteArray(1 shl 20)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        digest.update(buffer, 0, count)
                        output.write(buffer, 0, count)
                    }
                }
            }
            target.resolve("rootfs.version")
                .writeText(digest.digest().joinToString("") { "%02x".format(it) })
        }
    }
    sourceSets["main"].assets.srcDir(rootfsAssets)
    androidResources { noCompress += "bin" }

    tasks.matching { it.name.startsWith("merge") && it.name.endsWith("Assets") }.configureEach {
        dependsOn(copyCheck, bundleRootfs)
    }

    lint {
        disable += "ExpiredTargetSdkVersion"
    }
}
