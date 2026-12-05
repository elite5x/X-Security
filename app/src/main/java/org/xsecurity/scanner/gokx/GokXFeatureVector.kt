package org.xsecurity.scanner.gokx

import org.xsecurity.scanner.engine.GokXAssessment

/** Provisional indexes copied from the supplied Android demo; the training-time contract is unverified. */
internal object GokXFeatureIndex {
    const val PERMISSION_COUNT = 0
    const val PERMISSION_RISK = 1
    const val ACTIVITY_COUNT = 2
    const val SERVICE_COUNT = 3
    const val RECEIVER_COUNT = 4
    const val PROVIDER_COUNT = 5
    const val EXPORTED_RISK = 6
    const val DEBUGGABLE = 7
    const val SDK_DELTA = 8
    const val NATIVE_LIBS = 9
    const val ASSETS_ENTROPY = 10
    const val MANIFEST_OBFUSCATION = 11

    const val REFLECTION_API = 16
    const val CRYPTO_API = 17
    const val DYNAMIC_CODE = 18
    const val SMS_API = 19
    const val ACCESSIBILITY_API = 20
    const val OVERLAY_API = 21
    const val PACKER_INDICATORS = 22
    const val OBFUSCATION_ENTROPY = 23

    const val URL_COUNT = 32
    const val IP_COUNT = 33
    const val SOCKET_API = 35
    const val WEBVIEW_JAVASCRIPT = 36

    const val HIDDEN_ARCHIVE_FILES = 48
    const val ACCESSIBILITY_DECLARED = 50
    const val OVERLAY_DECLARED = 51
    const val RAW_SOCKET = 52

    const val INSTALL_RECENCY = 80
    const val SYSTEM_APP = 81
    const val TARGET_SDK = 83
}

/**
 * Fixed-size ONNX input plus an availability mask. Missing data is passed as zero
 * because the model has no mask input; callers must keep the result advisory.
 */
internal class GokXFeatureVector {
    private val values = FloatArray(GokXAssessment.FEATURE_COUNT)
    private val observed = BooleanArray(GokXAssessment.FEATURE_COUNT)

    val observedFeatureCount: Int
        get() = observed.count { it }

    fun setObserved(index: Int, normalizedValue: Float) {
        require(index in values.indices) { "GökX feature index out of range" }
        require(normalizedValue.isFinite() && normalizedValue in 0f..1f) {
            "GökX features must be finite and normalized to [0,1]"
        }
        values[index] = normalizedValue
        observed[index] = true
    }

    fun toInputArray(): FloatArray = values.copyOf()

    fun isObserved(index: Int): Boolean = observed[index]
}
