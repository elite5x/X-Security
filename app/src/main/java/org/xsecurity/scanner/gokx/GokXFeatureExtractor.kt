package org.xsecurity.scanner.gokx

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import org.xsecurity.scanner.device.InstalledApp
import org.xsecurity.scanner.engine.ScanResult
import org.xsecurity.scanner.engine.ThreatClassification
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.zip.ZipFile
import kotlin.math.ln
import kotlin.math.min

/**
 * Builds a provisional Android vector from APK metadata already available to X-Security.
 * It deliberately does not invent unavailable runtime/EDR values: missing dimensions stay
 * zero in the ONNX input and are counted as unavailable in the resulting diagnostic.
 */
internal object GokXFeatureExtractor {
    private const val MAX_ARCHIVE_ENTRIES = 10_000
    private const val MAX_DEX_SAMPLE_BYTES = 1024 * 1024
    private const val MAX_ASSET_SAMPLE_BYTES = 64 * 1024
    private const val MAX_APK_BYTES = 512L * 1024L * 1024L
    private const val COUNT_NORMALIZER = 30f
    private const val RISK_PERMISSION_NORMALIZER = 10f

    private val riskyPermissions = setOf(
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CONTACTS",
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.READ_CALL_LOG",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.SYSTEM_ALERT_WINDOW"
    )
    private val ipv4Pattern = Regex("(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])")

    private data class ArchiveSignals(
        val hasAndroidManifest: Boolean,
        val entriesComplete: Boolean,
        val nativeLibraryCount: Int,
        val hiddenEntryCount: Int,
        val dexEntryCount: Int,
        val dexText: String?,
        val dexSampleComplete: Boolean,
        val assetEntryCount: Int,
        val assetSample: ByteArray,
        val assetSampleComplete: Boolean
    )

    fun extract(
        context: Context,
        apkFile: File,
        scanResult: ScanResult,
        installedApp: InstalledApp? = null
    ): GokXFeatureVector? {
        if (!apkFile.isFile || apkFile.length() <= 0L || apkFile.length() > MAX_APK_BYTES) return null

        val packageInfo = readPackageInfo(context, apkFile) ?: return null
        val appInfo = packageInfo.applicationInfo ?: return null
        val archive = readArchiveSignals(apkFile) ?: return null
        if (!archive.hasAndroidManifest) return null

        val vector = GokXFeatureVector()
        val permissions = packageInfo.requestedPermissions.orEmpty().toList()
        val activities = packageInfo.activities.orEmpty().toList()
        val services = packageInfo.services.orEmpty().toList()
        val receivers = packageInfo.receivers.orEmpty().toList()
        val providers = packageInfo.providers.orEmpty().toList()
        val components = activities + services + receivers + providers

        vector.setObserved(
            GokXFeatureIndex.PERMISSION_COUNT,
            normalizedCount(permissions.size, COUNT_NORMALIZER)
        )
        vector.setObserved(
            GokXFeatureIndex.PERMISSION_RISK,
            normalizedCount(permissions.count { it in riskyPermissions }, RISK_PERMISSION_NORMALIZER)
        )
        vector.setObserved(GokXFeatureIndex.ACTIVITY_COUNT, normalizedCount(activities.size, COUNT_NORMALIZER))
        vector.setObserved(GokXFeatureIndex.SERVICE_COUNT, normalizedCount(services.size, COUNT_NORMALIZER))
        vector.setObserved(GokXFeatureIndex.RECEIVER_COUNT, normalizedCount(receivers.size, COUNT_NORMALIZER))
        vector.setObserved(GokXFeatureIndex.PROVIDER_COUNT, normalizedCount(providers.size, COUNT_NORMALIZER))
        vector.setObserved(
            GokXFeatureIndex.EXPORTED_RISK,
            if (components.isEmpty()) 0f else components.count { it.exported }.toFloat() / components.size.toFloat()
        )
        vector.setObserved(
            GokXFeatureIndex.DEBUGGABLE,
            if ((appInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0) 1f else 0f
        )
        if (appInfo.targetSdkVersion > 0) {
            vector.setObserved(
                GokXFeatureIndex.SDK_DELTA,
                ((appInfo.targetSdkVersion - 26) / 9f).coerceIn(0f, 1f)
            )
            vector.setObserved(GokXFeatureIndex.TARGET_SDK, (appInfo.targetSdkVersion / 35f).coerceIn(0f, 1f))
        }
        if (archive.entriesComplete) {
            vector.setObserved(
                GokXFeatureIndex.NATIVE_LIBS,
                normalizedCount(archive.nativeLibraryCount, 10f)
            )
            vector.setObserved(
                GokXFeatureIndex.HIDDEN_ARCHIVE_FILES,
                normalizedCount(archive.hiddenEntryCount, 20f)
            )
            if (archive.assetEntryCount == 0) {
                vector.setObserved(GokXFeatureIndex.ASSETS_ENTROPY, 0f)
            } else if (archive.assetSampleComplete) {
                vector.setObserved(
                    GokXFeatureIndex.ASSETS_ENTROPY,
                    entropyOf(archive.assetSample) ?: 0f
                )
            }
        }

        val componentNames = components.mapNotNull { it.name }
        if (componentNames.isNotEmpty()) {
            val shortNames = componentNames.count { it.substringAfterLast('.').length <= 2 }
            vector.setObserved(
                GokXFeatureIndex.MANIFEST_OBFUSCATION,
                shortNames.toFloat() / componentNames.size.toFloat()
            )
        }

        // The signature scan is complete before GökX runs, so this signal does not
        // depend on whether an APK contains DEX files or whether its DEX sample fits.
        val packerCount = scanResult.threats.count { ThreatClassification.isPackerIndicator(it) }
        vector.setObserved(
            GokXFeatureIndex.PACKER_INDICATORS,
            normalizedCount(packerCount, 10f)
        )

        if (archive.entriesComplete && archive.dexEntryCount == 0) {
            // A complete ZIP directory confirms there is no DEX/API content to count.
            listOf(
                GokXFeatureIndex.REFLECTION_API,
                GokXFeatureIndex.CRYPTO_API,
                GokXFeatureIndex.DYNAMIC_CODE,
                GokXFeatureIndex.SMS_API,
                GokXFeatureIndex.ACCESSIBILITY_API,
                GokXFeatureIndex.OVERLAY_API,
                GokXFeatureIndex.OBFUSCATION_ENTROPY,
                GokXFeatureIndex.URL_COUNT,
                GokXFeatureIndex.IP_COUNT,
                GokXFeatureIndex.SOCKET_API,
                GokXFeatureIndex.WEBVIEW_JAVASCRIPT,
                GokXFeatureIndex.RAW_SOCKET
            ).forEach { vector.setObserved(it, 0f) }
        } else if (archive.dexSampleComplete && archive.dexText != null) {
            val dex = archive.dexText
            vector.setObserved(
                GokXFeatureIndex.REFLECTION_API,
                normalizedCount(countMarkers(dex, "Ljava/lang/reflect/", "Class;->forName", "java/lang/reflect/"), 10f)
            )
            vector.setObserved(
                GokXFeatureIndex.CRYPTO_API,
                normalizedCount(countMarkers(dex, "javax/crypto/", "Ljavax/crypto/", "Cipher;->"), 10f)
            )
            vector.setObserved(
                GokXFeatureIndex.DYNAMIC_CODE,
                normalizedCount(countMarkers(dex, "DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader"), 10f)
            )
            vector.setObserved(
                GokXFeatureIndex.SMS_API,
                normalizedCount(countMarkers(dex, "SmsManager", "sendTextMessage", "android.permission.READ_SMS"), 10f)
            )
            vector.setObserved(
                GokXFeatureIndex.ACCESSIBILITY_API,
                normalizedCount(countMarkers(dex, "AccessibilityService", "performGlobalAction", "BIND_ACCESSIBILITY_SERVICE"), 10f)
            )
            vector.setObserved(
                GokXFeatureIndex.OVERLAY_API,
                normalizedCount(countMarkers(dex, "TYPE_APPLICATION_OVERLAY", "SYSTEM_ALERT_WINDOW"), 10f)
            )
            entropyOf(dex.toByteArray(StandardCharsets.ISO_8859_1))
                ?.let { vector.setObserved(GokXFeatureIndex.OBFUSCATION_ENTROPY, it) }

            vector.setObserved(
                GokXFeatureIndex.URL_COUNT,
                normalizedCount(countMarkers(dex, "http://", "https://"), 20f)
            )
            vector.setObserved(
                GokXFeatureIndex.IP_COUNT,
                normalizedCount(ipv4Pattern.findAll(dex).take(101).count(), 20f)
            )
            val socketMarkers = countMarkers(dex, "java/net/Socket", "DatagramSocket", "SocketChannel", "openConnection")
            vector.setObserved(GokXFeatureIndex.SOCKET_API, normalizedCount(socketMarkers, 10f))
            vector.setObserved(
                GokXFeatureIndex.WEBVIEW_JAVASCRIPT,
                normalizedCount(countMarkers(dex, "addJavascriptInterface", "setJavaScriptEnabled"), 10f)
            )
            vector.setObserved(
                GokXFeatureIndex.RAW_SOCKET,
                normalizedCount(countMarkers(dex, "java/net/Socket"), 10f)
            )
        }

        if (archive.entriesComplete) {
            // Metadata is supplied by PackageManager and the complete ZIP directory was read.
            vector.setObserved(
                GokXFeatureIndex.ACCESSIBILITY_DECLARED,
                if (services.any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" }) 1f else 0f
            )
            vector.setObserved(
                GokXFeatureIndex.OVERLAY_DECLARED,
                if ("android.permission.SYSTEM_ALERT_WINDOW" in permissions) 1f else 0f
            )
        }
        if (installedApp != null) {
            vector.setObserved(
                GokXFeatureIndex.SYSTEM_APP,
                if (installedApp.isSystem || installedApp.isUpdatedSystem) 1f else 0f
            )
        }
        return vector
    }

    private fun readPackageInfo(context: Context, file: File): PackageInfo? {
        val flags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getPackageArchiveInfo(
                    file.absolutePath,
                    PackageManager.PackageInfoFlags.of(flags.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageArchiveInfo(file.absolutePath, flags)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun readArchiveSignals(file: File): ArchiveSignals? = try {
        ZipFile(file).use { zip ->
            val dexSample = ByteArrayOutputStream(MAX_DEX_SAMPLE_BYTES)
            val assetSample = ByteArrayOutputStream(MAX_ASSET_SAMPLE_BYTES)
            val entries = zip.entries()
            var examined = 0
            var hasManifest = false
            var entriesComplete = true
            var nativeLibraries = 0
            var hiddenEntries = 0
            var dexEntries = 0
            var dexSampleComplete = true
            var assetEntries = 0
            var assetSampleComplete = true

            while (entries.hasMoreElements()) {
                if (examined >= MAX_ARCHIVE_ENTRIES) {
                    entriesComplete = false
                    dexSampleComplete = false
                    assetSampleComplete = false
                    break
                }
                val entry = entries.nextElement()
                examined++
                if (entry.isDirectory) continue
                val name = entry.name
                if (name == "AndroidManifest.xml") hasManifest = true
                if (name.startsWith("lib/") && name.endsWith(".so", ignoreCase = true)) nativeLibraries++
                if (name.split('/').any { it.startsWith('.') && it != "." && it != ".." }) hiddenEntries++

                if (name.startsWith("assets/")) {
                    assetEntries++
                    val remaining = MAX_ASSET_SAMPLE_BYTES - assetSample.size()
                    if (remaining <= 0) {
                        assetSampleComplete = false
                    } else {
                        zip.getInputStream(entry).use { input ->
                            val copied = copyAtMost(input, assetSample, remaining)
                            if (copied == remaining && input.read() != -1) assetSampleComplete = false
                            if (entry.size >= 0L && copied.toLong() < entry.size) assetSampleComplete = false
                        }
                    }
                }

                if (DEX_ENTRY.matches(name)) {
                    dexEntries++
                    val remaining = MAX_DEX_SAMPLE_BYTES - dexSample.size()
                    if (remaining <= 0) {
                        dexSampleComplete = false
                        continue
                    }
                    zip.getInputStream(entry).use { input ->
                        val copied = copyAtMost(input, dexSample, remaining)
                        if (copied == remaining && input.read() != -1) dexSampleComplete = false
                        if (entry.size >= 0L && copied.toLong() < entry.size) dexSampleComplete = false
                    }
                }
            }

            val dexBytes = dexSample.toByteArray()
            ArchiveSignals(
                hasAndroidManifest = hasManifest,
                entriesComplete = entriesComplete,
                nativeLibraryCount = nativeLibraries,
                hiddenEntryCount = hiddenEntries,
                dexEntryCount = dexEntries,
                dexText = if (dexEntries > 0 && dexBytes.isNotEmpty()) {
                    String(dexBytes, StandardCharsets.ISO_8859_1)
                } else {
                    null
                },
                dexSampleComplete = dexEntries > 0 && dexSampleComplete && dexBytes.isNotEmpty(),
                assetEntryCount = assetEntries,
                assetSample = assetSample.toByteArray(),
                assetSampleComplete = entriesComplete && assetSampleComplete
            )
        }
    } catch (_: Exception) {
        null
    }

    private fun copyAtMost(input: java.io.InputStream, output: ByteArrayOutputStream, limit: Int): Int {
        val buffer = ByteArray(8 * 1024)
        var copied = 0
        while (copied < limit) {
            val count = input.read(buffer, 0, min(buffer.size, limit - copied))
            if (count < 0) break
            if (count == 0) continue
            output.write(buffer, 0, count)
            copied += count
        }
        return copied
    }

    private fun entropyOf(bytes: ByteArray): Float? {
        if (bytes.isEmpty()) return null
        val frequencies = IntArray(256)
        bytes.forEach { frequencies[it.toInt() and 0xff]++ }
        val count = bytes.size.toDouble()
        var entropy = 0.0
        frequencies.forEach { frequency ->
            if (frequency > 0) {
                val probability = frequency / count
                entropy -= probability * ln(probability) / ln(2.0)
            }
        }
        return (entropy / 8.0).toFloat().coerceIn(0f, 1f)
    }

    private fun countMarkers(text: String, vararg markers: String): Int = markers.sumOf { marker ->
        var offset = 0
        var matches = 0
        while (matches < 100) {
            val index = text.indexOf(marker, offset, ignoreCase = true)
            if (index < 0) break
            matches++
            offset = index + marker.length
        }
        matches
    }

    private fun normalizedCount(count: Int, maximum: Float): Float =
        (count.coerceAtLeast(0).toFloat() / maximum).coerceIn(0f, 1f)

    private val DEX_ENTRY = Regex("^classes(?:[0-9]+)?\\.dex$", RegexOption.IGNORE_CASE)
}
