package org.xsecurity.scanner.gokx

import android.content.Context
import kotlinx.coroutines.CancellationException
import org.xsecurity.scanner.device.InstalledApp
import org.xsecurity.scanner.engine.GokXAssessment
import org.xsecurity.scanner.engine.ScanResult
import java.io.File

/** Adds an advisory GökX reconstruction diagnostic after the signature scan. */
internal object GokXScanAnalyzer {
    fun cacheFingerprint(context: Context, signatureFingerprint: String): String =
        "$signatureFingerprint|${GokXSettings.cacheFingerprint(context)}"

    fun assess(
        context: Context,
        apkFile: File,
        signatureResult: ScanResult,
        installedApp: InstalledApp? = null
    ): ScanResult {
        if (!GokXSettings.isEnabled(context)) return signatureResult

        if (!signatureResult.isComplete || signatureResult.partialScan) {
            return signatureResult.copy(
                gokxAssessment = GokXAssessment(
                    status = GokXAssessment.Status.INCOMPLETE_SCAN,
                    skippedApkCount = 1
                )
            )
        }

        val vector = try {
            GokXFeatureExtractor.extract(context.applicationContext, apkFile, signatureResult, installedApp)
        } catch (_: Exception) {
            null
        } ?: return signatureResult.copy(
            gokxAssessment = GokXAssessment(
                status = GokXAssessment.Status.UNSUPPORTED_INPUT,
                skippedApkCount = 1
            )
        )

        // The user may have turned GökX off while the signature scan/extraction was running.
        if (!GokXSettings.isEnabled(context)) return signatureResult

        val assessment = try {
            val engine = GokXOnnxRuntime.get(context.applicationContext)
            val rawMse = engine.reconstructionMse(vector)
            GokXAssessment(
                status = GokXAssessment.Status.UNCALIBRATED,
                rawMse = rawMse,
                observedFeatureCount = vector.observedFeatureCount,
                evaluatedApkCount = 1,
                modelSha256 = engine.modelSha256
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            GokXAssessment(
                status = GokXAssessment.Status.UNAVAILABLE,
                observedFeatureCount = vector.observedFeatureCount,
                skippedApkCount = 1
            )
        } catch (_: LinkageError) {
            // An absent/incompatible native AAR disables GökX only; signatures remain valid.
            GokXAssessment(
                status = GokXAssessment.Status.UNAVAILABLE,
                observedFeatureCount = vector.observedFeatureCount,
                skippedApkCount = 1
            )
        }

        // Deliberately only attach diagnostic metadata: status, findings, and actions are unchanged.
        return signatureResult.copy(gokxAssessment = assessment)
    }
}
