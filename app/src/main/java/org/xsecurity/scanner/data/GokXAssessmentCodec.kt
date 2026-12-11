package org.xsecurity.scanner.data

import org.json.JSONObject
import org.xsecurity.scanner.engine.GokXAssessment

/** Optional, backward-compatible JSON codec for local GökX diagnostic metadata. */
internal object GokXAssessmentCodec {
    fun encode(assessment: GokXAssessment): JSONObject = JSONObject().apply {
        put("status", assessment.status.name)
        put("rawMse", assessment.rawMse?.toDouble() ?: JSONObject.NULL)
        put("observedFeatures", assessment.observedFeatureCount)
        put("totalFeatures", assessment.totalFeatureCount)
        put("evaluatedApks", assessment.evaluatedApkCount)
        put("skippedApks", assessment.skippedApkCount)
        put("modelSha256", assessment.modelSha256)
        put("featureSchema", assessment.featureSchema)
        put("diagnosticCode", assessment.diagnosticCode?.name ?: JSONObject.NULL)
    }

    fun decode(json: JSONObject?): GokXAssessment? {
        if (json == null) return null
        return runCatching {
            val status = GokXAssessment.Status.valueOf(json.optString("status"))
            val mse = if (json.isNull("rawMse")) {
                null
            } else {
                json.optDouble("rawMse", Double.NaN).toFloat().takeIf { it.isFinite() }
            }
            GokXAssessment(
                status = status,
                rawMse = mse,
                observedFeatureCount = json.optInt("observedFeatures", 0)
                    .coerceIn(0, GokXAssessment.FEATURE_COUNT),
                totalFeatureCount = json.optInt("totalFeatures", GokXAssessment.FEATURE_COUNT),
                evaluatedApkCount = json.optInt("evaluatedApks", 0).coerceIn(0, 10_000),
                skippedApkCount = json.optInt("skippedApks", 0).coerceIn(0, 10_000),
                modelSha256 = json.optString("modelSha256", GokXAssessment.MODEL_SHA256)
                    .takeIf { it.matches(Regex("[0-9a-f]{64}")) }
                    ?: GokXAssessment.MODEL_SHA256,
                featureSchema = json.optString("featureSchema", "unknown")
                    .takeIf { it.isNotBlank() && it.length <= 64 }
                    ?: "unknown",
                diagnosticCode = if (status == GokXAssessment.Status.UNAVAILABLE) {
                    runCatching {
                        GokXAssessment.DiagnosticCode.valueOf(json.optString("diagnosticCode"))
                    }.getOrNull()
                } else {
                    null
                }
            )
        }.getOrNull()
    }
}
