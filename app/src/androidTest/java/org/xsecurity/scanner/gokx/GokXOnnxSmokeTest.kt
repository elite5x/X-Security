package org.xsecurity.scanner.gokx

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import android.content.Context
import android.content.pm.PackageManager
import org.junit.Assert.assertEquals
import org.xsecurity.scanner.engine.GokXAssessment
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class GokXOnnxSmokeTest {
    @Test
    @Suppress("DEPRECATION")
    fun runtimeTelemetryInitializerIsNotMergedIntoTheApp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val packageInfo = context.packageManager.getPackageInfo(
            context.packageName,
            PackageManager.GET_PROVIDERS or PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS
        )
        val runtimeComponents = buildList {
            addAll(packageInfo.providers.orEmpty().map { it.name })
            addAll(packageInfo.activities.orEmpty().map { it.name })
            addAll(packageInfo.services.orEmpty().map { it.name })
            addAll(packageInfo.receivers.orEmpty().map { it.name })
        }

        assertFalse(runtimeComponents.any { it.startsWith("ai.onnxruntime.") })
    }

    @Test
    fun bundledInt8ModelAcceptsAndReconstructs96FloatInputs() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val vector = GokXFeatureVector()
        repeat(96) { vector.setObserved(it, 0f) }

        GokXOnnxEngine.create(context).use { engine ->
            assertEquals(GokXAssessment.MODEL_SHA256, engine.modelSha256)
            val rawMse = engine.reconstructionMse(vector)
            assertTrue(rawMse.isFinite())
            assertTrue(rawMse >= 0f)
        }
    }
}
