package org.xsecurity.scanner.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.xsecurity.scanner.engine.GokXAssessment
import org.xsecurity.scanner.engine.ScanResult
import org.xsecurity.scanner.engine.ScanStatus
import org.xsecurity.scanner.engine.ThreatMatch

class ScanStoreCodecTest {
    @Test
    fun resultCodecPreservesFindingsAndPartialCoverage() {
        val result = ScanResult(
            status = ScanStatus.THREATS_FOUND,
            filePath = "device://installed-apps",
            fileName = "Installed apps (2)",
            fileSize = 1234L,
            threats = listOf(ThreatMatch("YARA", "Android_Packer_Jiagu")),
            bytesScanned = 900L,
            durationMillis = 34_853L,
            engineWarnings = listOf("one app could not be scanned"),
            errorMessage = "one app could not be scanned",
            partialScan = true,
            gokxAssessment = GokXAssessment(
                status = GokXAssessment.Status.UNCALIBRATED,
                rawMse = 0.0123f,
                observedFeatureCount = 29,
                evaluatedApkCount = 1
            )
        )

        val decoded = requireNotNull(ScanStore.decode(ScanStore.encode(result)))

        assertEquals(result, decoded)
        assertTrue(decoded.hasFindings)
        assertFalse(decoded.isInfected)
        assertTrue(decoded.partialScan)
        assertEquals(1234L, decoded.fileSize)
        assertEquals(900L, decoded.bytesScanned)
    }

    @Test
    fun unavailableGokxDiagnosticCodeSurvivesResultPersistence() {
        val result = ScanResult(
            status = ScanStatus.CLEAN,
            filePath = "/a.apk",
            fileName = "a.apk",
            fileSize = 10L,
            gokxAssessment = GokXAssessment(
                status = GokXAssessment.Status.UNAVAILABLE,
                skippedApkCount = 1,
                diagnosticCode = GokXAssessment.DiagnosticCode.MODEL_OR_SESSION_UNAVAILABLE
            )
        )

        val decoded = requireNotNull(ScanStore.decode(ScanStore.encode(result)))

        assertEquals(result, decoded)
        assertEquals(
            GokXAssessment.DiagnosticCode.MODEL_OR_SESSION_UNAVAILABLE,
            decoded.gokxAssessment?.diagnosticCode
        )
    }

    @Test
    fun olderResultJsonDefaultsMissingPartialFlagToFalse() {
        val decoded = requireNotNull(
            ScanStore.decode(
                """{"status":"CLEAN","filePath":"/a.apk","fileName":"a.apk","fileSize":10,"threats":[]}"""
            )
        )
        assertFalse(decoded.partialScan)
    }

    @Test
    fun cumulativeCounterCountsPublishedResultRecordsNotFiles() {
        assertEquals(12, ScanStore.nextPublishedResultCount(11))
        assertEquals(Int.MAX_VALUE, ScanStore.nextPublishedResultCount(Int.MAX_VALUE))
        assertEquals(1, ScanStore.nextPublishedResultCount(-1))
    }
}
