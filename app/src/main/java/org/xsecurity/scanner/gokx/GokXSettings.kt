package org.xsecurity.scanner.gokx

import android.content.Context
import androidx.core.content.edit
import org.xsecurity.scanner.engine.GokXAssessment

/** Explicit, local user control for the optional GökX diagnostic pass. */
object GokXSettings {
    private const val PREFERENCES = "xsec_gokx_settings"
    private const val KEY_ENABLED = "enabled"

    /** Disabled by default until the feature mapping and anomaly thresholds are calibrated. */
    fun isEnabled(context: Context): Boolean = preferences(context).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, enabled: Boolean) {
        preferences(context).edit { putBoolean(KEY_ENABLED, enabled) }
        if (!enabled) GokXOnnxRuntime.release()
    }

    /** Included in the device-scan cache key so toggling GökX or changing the model never reuses stale results. */
    fun cacheFingerprint(context: Context): String {
        if (!isEnabled(context)) return "gokx-off"
        val modelHash = GokXOnnxEngine.modelSha256ForCache(context) ?: "unavailable"
        return "gokx-on:$modelHash:${GokXAssessment.FEATURE_SCHEMA}"
    }

    private fun preferences(context: Context) =
        context.applicationContext.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
}
