package org.xsecurity.scanner.engine

/** Tek bir tespit kaydi (YARA kurali veya ClamAV imzasi). */
data class ThreatMatch(
    val engine: String,
    val name: String,
    val detail: String? = null,
    val position: Long? = null
)

/**
 * A small, explicit distinction between a malware signature and a packer marker.
 * The shipped Android_Packer_* / Android.Packer.* rules identify packaging tools;
 * that metadata alone is not evidence that the packaged app is malicious and must
 * never trigger automatic containment or an uninstall recommendation.
 */
object ThreatClassification {
    private val packerPrefixes = listOf("Android_Packer_", "Android.Packer.")

    fun isPackerIndicator(threat: ThreatMatch): Boolean = isPackerIndicatorName(threat.name)

    fun isPackerIndicatorName(name: String): Boolean {
        val ruleName = name.trim().substringAfterLast(':').trim()
        return packerPrefixes.any { prefix -> ruleName.startsWith(prefix, ignoreCase = true) }
    }

    fun actionableThreats(threats: List<ThreatMatch>): List<ThreatMatch> =
        threats.filterNot { isPackerIndicator(it) }

    fun hasActionableThreats(threats: List<ThreatMatch>): Boolean =
        threats.any { !isPackerIndicator(it) }

    fun hasPackerOnlyIndicators(threats: List<ThreatMatch>): Boolean =
        threats.isNotEmpty() && threats.all { isPackerIndicator(it) }
}

enum class ScanStatus {
    /** Tarama tamamlandi, hicbir imza eslesmedi. */
    CLEAN,

    /** En az bir imza/kural eslesti. */
    THREATS_FOUND,

    /** Dosya okunamadi veya tarama tamamlanamadi. */
    FAILED;

    val isComplete: Boolean get() = this == CLEAN || this == THREATS_FOUND
}

/**
 * Tarama sonucu.
 *
 * A signature match is a finding, not automatically a confirmed malware verdict.
 * Packer-only matches remain visible in [threats] and [hasFindings], but are
 * excluded from [isInfected]/[hasActionableThreats] so they cannot be treated as
 * known-bad by AutoPilot.
 */
data class ScanResult(
    val status: ScanStatus,
    val filePath: String,
    val fileName: String,
    val fileSize: Long,
    val sha256: String? = null,
    val threats: List<ThreatMatch> = emptyList(),
    val bytesScanned: Long = 0L,
    val durationMillis: Long = 0L,
    val engineWarnings: List<String> = emptyList(),
    val errorMessage: String? = null,
    /**
     * ALI-18 EK-2: icerigin tamami taranamadi (truncation / atlanan ZIP girdisi /
     * bozuk arsiv). `true` ise "temiz" hukmu eksik kanita dayanir; arayuz bunu
     * durustce gosterir.
     */
    val partialScan: Boolean = false,
    /** GökX raw reconstruction diagnostic; never a threat verdict or actionable finding. */
    val gokxAssessment: GokXAssessment? = null
) {
    val hasFindings: Boolean get() = threats.isNotEmpty()
    val actionableThreats: List<ThreatMatch> get() = ThreatClassification.actionableThreats(threats)
    val indicatorThreats: List<ThreatMatch> get() = threats.filter { ThreatClassification.isPackerIndicator(it) }
    val hasActionableThreats: Boolean get() = actionableThreats.isNotEmpty()
    val hasPackerOnlyIndicators: Boolean get() = ThreatClassification.hasPackerOnlyIndicators(threats)
    val isInfected: Boolean get() = hasActionableThreats
    val isComplete: Boolean get() = status.isComplete && errorMessage == null
    val yaraThreats: List<ThreatMatch> get() = threats.filter { it.engine == ENGINE_YARA }
    val clamAvThreats: List<ThreatMatch> get() = threats.filter { it.engine == ENGINE_CLAMAV }
    val clamHashThreats: List<ThreatMatch> get() = threats.filter { it.engine == ENGINE_CLAM_HASH }

    companion object {
        const val ENGINE_YARA = "YARA"
        const val ENGINE_CLAMAV = "ClamAV"
        const val ENGINE_CLAM_HASH = "ClamAV-hash"

        fun failed(filePath: String, message: String, warnings: List<String> = emptyList()): ScanResult =
            ScanResult(
                status = ScanStatus.FAILED,
                filePath = filePath,
                fileName = filePath.substringAfterLast('/'),
                fileSize = 0L,
                engineWarnings = warnings,
                errorMessage = message
            )
    }
}
