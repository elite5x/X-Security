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
        } catch (cancelled: CancellationException) {
            throw cancelled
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

        val runtime = try {
            GokXOnnxRuntime.get(context.applicationContext)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            return signatureResult.copy(
                gokxAssessment = unavailableAssessment(vector, initializationFailureCode(error))
            )
        } catch (error: LinkageError) {
            return signatureResult.copy(
                gokxAssessment = unavailableAssessment(
                    vector,
                    GokXAssessment.DiagnosticCode.NATIVE_RUNTIME_UNAVAILABLE
                )
            )
        }

        val assessment = try {
            val rawMse = runtime.reconstructionMse(vector)
            GokXAssessment(
                status = GokXAssessment.Status.UNCALIBRATED,
                rawMse = rawMse,
                observedFeatureCount = vector.observedFeatureCount,
                evaluatedApkCount = 1,
                modelSha256 = runtime.modelSha256
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            unavailableAssessment(
                vector,
                GokXAssessment.DiagnosticCode.INFERENCE_FAILED,
                runtime.modelSha256
            )
        } catch (_: LinkageError) {
            unavailableAssessment(
                vector,
                GokXAssessment.DiagnosticCode.NATIVE_RUNTIME_UNAVAILABLE,
                runtime.modelSha256
            )
        }

        // Deliberately only attach diagnostic metadata: status, findings, and actions are unchanged.
        return signatureResult.copy(gokxAssessment = assessment)
    }

    private fun unavailableAssessment(
        vector: GokXFeatureVector,
        code: GokXAssessment.DiagnosticCode,
        modelSha256: String = GokXAssessment.MODEL_SHA256
    ) = GokXAssessment(
        status = GokXAssessment.Status.UNAVAILABLE,
        observedFeatureCount = vector.observedFeatureCount,
        skippedApkCount = 1,
        modelSha256 = modelSha256,
        diagnosticCode = code
    )

    private fun initializationFailureCode(error: Throwable): GokXAssessment.DiagnosticCode {
        var cause: Throwable? = error
        repeat(8) {
            if (cause is LinkageError) return GokXAssessment.DiagnosticCode.NATIVE_RUNTIME_UNAVAILABLE
            cause = cause?.cause
        }
        return GokXAssessment.DiagnosticCode.MODEL_OR_SESSION_UNAVAILABLE
    }
}
