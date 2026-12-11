package org.xsecurity.scanner.engine

import kotlin.math.roundToInt

/**
 * Local, non-verdict GökX model output. The supplied ONNX graph reconstructs a
 * 96-float vector; it does not emit a calibrated probability or a malware label.
 * Keep this separate from [ThreatMatch] so it cannot affect AutoPilot or containment.
 */
data class GokXAssessment(
    val status: Status,
    /** Mean squared reconstruction error across all 96 inputs, including unavailable inputs. */
    val rawMse: Float? = null,
    /** Number of input dimensions populated from observed APK/device metadata. */
    val observedFeatureCount: Int = 0,
    val totalFeatureCount: Int = FEATURE_COUNT,
    /** Number of APK inputs included in the score (1 for an individual APK). */
    val evaluatedApkCount: Int = 0,
    /** APK inputs skipped or unavailable in this assessment. */
    val skippedApkCount: Int = 0,
    /** SHA-256 of the bundled INT8 ONNX file, for local result provenance. */
    val modelSha256: String = MODEL_SHA256,
    /** Provisional Android input mapping version used to produce this diagnostic. */
    val featureSchema: String = FEATURE_SCHEMA,
    /** Coarse, non-sensitive cause when inference is unavailable; never stores exception text. */
    val diagnosticCode: DiagnosticCode? = null
) {
    enum class Status {
        /** Inference ran, but the feature contract/threshold is not calibrated for threat verdicts. */
        UNCALIBRATED,
        /** Runtime, model integrity, or inference failed; signature scanning remains authoritative. */
        UNAVAILABLE,
        /** The target could not be confirmed as a supported APK. */
        UNSUPPORTED_INPUT,
        /** GökX was skipped because the signature scan was incomplete. */
        INCOMPLETE_SCAN
    }

    /** Stable diagnostic categories; raw exceptions, file paths, and APK metadata are not saved. */
    enum class DiagnosticCode {
        NATIVE_RUNTIME_UNAVAILABLE,
        MODEL_OR_SESSION_UNAVAILABLE,
        INFERENCE_FAILED
    }

    init {
        require(observedFeatureCount in 0..totalFeatureCount)
        require(totalFeatureCount == FEATURE_COUNT)
        require(evaluatedApkCount >= 0 && skippedApkCount >= 0)
        require(featureSchema.isNotBlank() && featureSchema.length <= 64)
        require(rawMse == null || (rawMse.isFinite() && rawMse >= 0f))
        require((status == Status.UNCALIBRATED) == (rawMse != null))
        require(diagnosticCode == null || status == Status.UNAVAILABLE)
    }

    companion object {
        const val FEATURE_COUNT = 96
        const val FEATURE_SCHEMA = "android96-preview2-assets-sampling"
        const val MODEL_SHA256 = "6be67ecdd73d5985aaf1245e5d60db3edb58f3324ec9cdd34d1d10fb55f6fb5c"

        /**
         * Combines split-APK or device-scan diagnostics without turning them into findings.
         * Scores are weighted by the number of APKs represented by each assessment.
         */
        fun aggregate(assessments: Iterable<GokXAssessment>): GokXAssessment? {
            val items = assessments.toList()
            if (items.isEmpty()) return null

            val scored = items.filter { it.status == Status.UNCALIBRATED && it.rawMse != null }
            val evaluated = items.sumOf { it.evaluatedApkCount }
            val skipped = items.sumOf { it.skippedApkCount }
            if (scored.isNotEmpty()) {
                val scoreWeight = scored.sumOf { it.evaluatedApkCount.coerceAtLeast(1) }
                val weightedMse = scored.sumOf {
                    it.rawMse!!.toDouble() * it.evaluatedApkCount.coerceAtLeast(1)
                } / scoreWeight.toDouble()
                val meanObserved = scored.sumOf {
                    it.observedFeatureCount.toDouble() * it.evaluatedApkCount.coerceAtLeast(1)
                } / scoreWeight.toDouble()
                return GokXAssessment(
                    status = Status.UNCALIBRATED,
                    rawMse = weightedMse.toFloat(),
                    observedFeatureCount = meanObserved.roundToInt().coerceIn(0, FEATURE_COUNT),
                    evaluatedApkCount = evaluated,
                    skippedApkCount = skipped,
                    modelSha256 = scored.first().modelSha256,
                    featureSchema = scored.first().featureSchema
                )
            }

            val status = when {
                items.any { it.status == Status.UNAVAILABLE } -> Status.UNAVAILABLE
                items.any { it.status == Status.INCOMPLETE_SCAN } -> Status.INCOMPLETE_SCAN
                else -> Status.UNSUPPORTED_INPUT
            }
            return GokXAssessment(
                status = status,
                observedFeatureCount = items.map { it.observedFeatureCount }.average()
                    .takeIf { it.isFinite() }?.roundToInt()?.coerceIn(0, FEATURE_COUNT) ?: 0,
                evaluatedApkCount = evaluated,
                skippedApkCount = skipped,
                modelSha256 = items.first().modelSha256,
                featureSchema = items.first().featureSchema,
                diagnosticCode = items.firstOrNull {
                    it.status == Status.UNAVAILABLE && it.diagnosticCode != null
                }?.diagnosticCode
            )
        }
    }
}
