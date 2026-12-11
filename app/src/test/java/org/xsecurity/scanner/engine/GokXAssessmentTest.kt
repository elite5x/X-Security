package org.xsecurity.scanner.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GokXAssessmentTest {
    @Test
    fun aggregationWeightsRawMseAndFeatureCoverageWithoutThreatSemantics() {
        val first = GokXAssessment(
            status = GokXAssessment.Status.UNCALIBRATED,
            rawMse = 0.01f,
            observedFeatureCount = 24,
            evaluatedApkCount = 1
        )
        val second = GokXAssessment(
            status = GokXAssessment.Status.UNCALIBRATED,
            rawMse = 0.03f,
            observedFeatureCount = 48,
            evaluatedApkCount = 1,
            skippedApkCount = 1
        )

        val aggregate = requireNotNull(GokXAssessment.aggregate(listOf(first, second)))
        assertEquals(GokXAssessment.Status.UNCALIBRATED, aggregate.status)
        assertEquals(GokXAssessment.FEATURE_SCHEMA, aggregate.featureSchema)
        assertEquals(0.02f, aggregate.rawMse!!, 0.000001f)
        assertEquals(36, aggregate.observedFeatureCount)
        assertEquals(2, aggregate.evaluatedApkCount)
        assertEquals(1, aggregate.skippedApkCount)

        val clean = ScanResult(ScanStatus.CLEAN, "/a.apk", "a.apk", 10L)
            .copy(gokxAssessment = aggregate)
        assertEquals(ScanStatus.CLEAN, clean.status)
        assertTrue(clean.threats.isEmpty())
        assertFalse(clean.isInfected)
    }

    @Test
    fun aggregatedUnavailableInputsPreserveOnlyTheSanitizedDiagnosticCode() {
        val unavailable = GokXAssessment(
            status = GokXAssessment.Status.UNAVAILABLE,
            skippedApkCount = 1,
            diagnosticCode = GokXAssessment.DiagnosticCode.NATIVE_RUNTIME_UNAVAILABLE
        )

        val aggregate = requireNotNull(GokXAssessment.aggregate(listOf(unavailable)))

        assertEquals(GokXAssessment.Status.UNAVAILABLE, aggregate.status)
        assertEquals(
            GokXAssessment.DiagnosticCode.NATIVE_RUNTIME_UNAVAILABLE,
            aggregate.diagnosticCode
        )
    }

    @Test
    fun emptyAndUnavailableInputsDoNotCreateScores() {
        assertNull(GokXAssessment.aggregate(emptyList()))
        val unavailable = requireNotNull(
            GokXAssessment.aggregate(
                listOf(GokXAssessment(status = GokXAssessment.Status.UNAVAILABLE, skippedApkCount = 1))
            )
        )
        assertEquals(GokXAssessment.Status.UNAVAILABLE, unavailable.status)
        assertNull(unavailable.rawMse)
    }
}
