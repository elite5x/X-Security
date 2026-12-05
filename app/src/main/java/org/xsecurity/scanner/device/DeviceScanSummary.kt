package org.xsecurity.scanner.device

import org.xsecurity.scanner.engine.GokXAssessment
import org.xsecurity.scanner.engine.ScanResult
import org.xsecurity.scanner.engine.ScanStatus
import org.xsecurity.scanner.engine.ThreatClassification
import org.xsecurity.scanner.engine.ThreatMatch
import java.util.LinkedHashMap

/**
 * Tek bir kurulu uygulamanin tarama sonucu (UI + kalicilama modeli).
 *
 * [fileSizeBytes] and [bytesScanned] aggregate the base APK and split APK results.
 * A packer marker remains a finding, but is not considered a confirmed infection.
 */
data class AppScanEntry(
    val packageName: String,
    val label: String,
    val status: ScanStatus,
    val threats: List<ThreatMatch> = emptyList(),
    val sha256: String? = null,
    val errorMessage: String? = null,
    val versionName: String? = null,
    val fileSizeBytes: Long = 0L,
    val bytesScanned: Long = 0L,
    val durationMillis: Long = 0L,
    /**
     * P0 false-positive brake: system / updated-system package (`FLAG_SYSTEM` /
     * `FLAG_UPDATED_SYSTEM_APP`). Scan-result UI must never offer Remove/Quarantine for it.
     * Defaults to false for entries decoded from older caches.
     */
    val isSystemPackage: Boolean = false,
    /**
     * ALI-18 EK-2: uygulamanin en az bir APK'si kismi tarandi. Eski
     * onbelleklerde yoktur -> `false`.
     */
    val partialScan: Boolean = false,
    /** Advisory model diagnostic only; never included in [threats] or verdict policy. */
    val gokxAssessment: GokXAssessment? = null
) {
    val hasFindings: Boolean get() = threats.isNotEmpty()
    val actionableThreats: List<ThreatMatch> get() = ThreatClassification.actionableThreats(threats)
    val indicatorThreats: List<ThreatMatch> get() = threats.filter { ThreatClassification.isPackerIndicator(it) }
    val hasActionableThreats: Boolean get() = actionableThreats.isNotEmpty()
    val hasPackerIndicators: Boolean get() = indicatorThreats.isNotEmpty()
    val hasPackerOnlyIndicators: Boolean get() = ThreatClassification.hasPackerOnlyIndicators(threats)
    val isInfected: Boolean get() = hasActionableThreats
    val isFailed: Boolean get() = status == ScanStatus.FAILED || errorMessage != null
}

/**
 * Cihaz taramasinin saf ozet/birlestirme mantigi.
 *
 * Birden fazla APK (temel + split) tek uygulamaya aittir; sonuclar tek girdide
 * birlesir. Tum girdiler de mevcut [ScanStore]/gecmis kartinin anladigi tek bir
 * [ScanResult]'a indirgenir — boylece "Son tarama" karti cihaz taramasini da gosterir.
 */
object DeviceScanSummary {

    const val DEVICE_SCAN_RESULT_PATH = "device://installed-apps"

    /** Ayni uygulamanin birden fazla APK sonucunu tek girdiye indirger. */
    fun mergeEntry(app: InstalledApp, results: List<ScanResult>): AppScanEntry {
        val threats = LinkedHashMap<String, ThreatMatch>()
        results.flatMap { it.threats }.forEach { threats.putIfAbsent("${it.engine}:${it.name}", it) }
        val failed = results.filter { !it.isComplete }
        val hasFindings = threats.isNotEmpty()
        val status = when {
            hasFindings -> ScanStatus.THREATS_FOUND
            results.isEmpty() || failed.isNotEmpty() -> ScanStatus.FAILED
            else -> ScanStatus.CLEAN
        }
        return AppScanEntry(
            packageName = app.packageName,
            label = app.displayName,
            status = status,
            threats = threats.values.toList(),
            sha256 = results.firstOrNull()?.sha256,
            errorMessage = failed.firstNotNullOfOrNull { it.errorMessage },
            versionName = app.versionName,
            fileSizeBytes = results.sumOf { it.fileSize },
            bytesScanned = results.sumOf { it.bytesScanned },
            durationMillis = results.sumOf { it.durationMillis },
            // System and updated-system apps are carried into the UI so it can show the
            // "no action" treatment instead of a Remove button.
            isSystemPackage = app.isSystem || app.isUpdatedSystem,
            partialScan = results.any { it.partialScan } ||
                (failed.isNotEmpty() && results.any { it.isComplete }),
            gokxAssessment = GokXAssessment.aggregate(results.mapNotNull { it.gokxAssessment })
        )
    }

    /**
     * Tum uygulama sonuclarini gecmis kartinin anladigi tek [ScanResult]'a cevirir.
     * Tehdit adi `Etiket (paket): imza` bicimindedir ki liste tek basina anlasilsin.
     */
    fun toScanResult(entries: List<AppScanEntry>, durationMillis: Long, displayName: String): ScanResult {
        val findings = entries.filter { it.hasFindings }.flatMap { entry ->
            entry.threats.map { threat ->
                threat.copy(
                    name = "${entry.label}: ${threat.name}",
                    detail = listOfNotNull(entry.packageName, threat.detail).joinToString(" · ")
                )
            }
        }
        val failed = failedCount(entries)
        val incomplete = incompleteCount(entries)
        val warnings = if (incomplete > 0) {
            listOf("$incomplete installed app(s) have incomplete scan coverage")
        } else {
            emptyList()
        }
        val status = when {
            findings.isNotEmpty() -> ScanStatus.THREATS_FOUND
            entries.isNotEmpty() && failed > 0 -> ScanStatus.FAILED
            else -> ScanStatus.CLEAN
        }
        val errorMessage = when {
            incomplete == 0 -> null
            incomplete == entries.size -> "All eligible apps had incomplete APK coverage"
            else -> "$incomplete installed app(s) had incomplete APK coverage"
        }
        return ScanResult(
            status = status,
            filePath = DEVICE_SCAN_RESULT_PATH,
            fileName = displayName,
            fileSize = entries.sumOf { it.fileSizeBytes },
            sha256 = null,
            threats = findings,
            bytesScanned = entries.sumOf { it.bytesScanned },
            durationMillis = durationMillis,
            engineWarnings = warnings,
            errorMessage = errorMessage,
            // Any unreadable target means the device-wide result has incomplete coverage.
            partialScan = entries.any { it.partialScan || it.isFailed },
            gokxAssessment = GokXAssessment.aggregate(entries.mapNotNull { it.gokxAssessment })
        )
    }

    /**
     * v24 stored a zero-byte aggregate for device scans while retaining per-app byte
     * totals. Recover only that legacy case; never replace a non-zero summary.
     */
    fun restoreLegacyByteCount(result: ScanResult?, entries: List<AppScanEntry>): ScanResult? {
        if (result == null || result.filePath != DEVICE_SCAN_RESULT_PATH || result.bytesScanned != 0L) return result
        val restoredBytes = entries.sumOf { it.bytesScanned }
        return if (restoredBytes > 0L) result.copy(bytesScanned = restoredBytes) else result
    }

    /** Number of installed apps with at least one signature finding (including indicators). */
    fun flaggedCount(entries: List<AppScanEntry>): Int = entries.count { it.hasFindings }

    /** Number of apps with an actionable, non-packer signature match. */
    fun infectedCount(entries: List<AppScanEntry>): Int = entries.count { it.hasActionableThreats }

    fun failedCount(entries: List<AppScanEntry>): Int = entries.count { it.isFailed }

    /** Apps with an error or partial result; a partial app is not counted as fully scanned. */
    fun incompleteCount(entries: List<AppScanEntry>): Int = entries.count { it.isFailed || it.partialScan }

    fun cleanCount(entries: List<AppScanEntry>): Int = entries.count { it.status == ScanStatus.CLEAN }
}
