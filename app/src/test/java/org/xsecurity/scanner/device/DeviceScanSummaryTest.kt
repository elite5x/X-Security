package org.xsecurity.scanner.device

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.xsecurity.scanner.engine.GokXAssessment
import org.xsecurity.scanner.engine.ScanResult
import org.xsecurity.scanner.engine.ScanStatus
import org.xsecurity.scanner.engine.ThreatMatch

class DeviceScanSummaryTest {

    private val app = InstalledApp(packageName = "com.evil.spy", label = "Calculator", sourceDir = "/data/app/x/base.apk", versionName = "1.2")

    private fun clean(path: String) = ScanResult(
        status = ScanStatus.CLEAN,
        filePath = path,
        fileName = path.substringAfterLast('/'),
        fileSize = 10L,
        sha256 = "abc",
        bytesScanned = 10L
    )

    private fun infected(path: String, vararg names: String) = ScanResult(
        status = ScanStatus.THREATS_FOUND,
        filePath = path,
        fileName = path.substringAfterLast('/'),
        fileSize = 10L,
        sha256 = "def",
        bytesScanned = 7L,
        threats = names.map { ThreatMatch(engine = "ClamAV-hash", name = it, detail = "sha256") }
    )

    @Test
    fun mergesSplitApkResultsIntoOneEntryAndDedupesThreats() {
        val entry = DeviceScanSummary.mergeEntry(
            app,
            listOf(infected("/a/base.apk", "Stalker.A"), infected("/a/split.apk", "Stalker.A", "Stalker.B"))
        )
        assertEquals(ScanStatus.THREATS_FOUND, entry.status)
        assertEquals(listOf("Stalker.A", "Stalker.B"), entry.threats.map { it.name })
        assertEquals("Calculator", entry.label)
        assertEquals("1.2", entry.versionName)
        assertEquals(20L, entry.fileSizeBytes)
        assertEquals(14L, entry.bytesScanned)
        assertTrue(entry.isInfected)
        assertTrue(entry.hasFindings)
    }

    @Test
    fun partialFailureIsNotReportedAsCleanWhenOneApkScanned() {
        val entry = DeviceScanSummary.mergeEntry(
            app,
            listOf(clean("/a/base.apk"), ScanResult.failed("/a/split.apk", "unreadable"))
        )
        assertEquals(ScanStatus.FAILED, entry.status)
        assertEquals("unreadable", entry.errorMessage)
        assertTrue(entry.isFailed)
        assertTrue(entry.partialScan)
        assertEquals(1, DeviceScanSummary.incompleteCount(listOf(entry)))
    }

    @Test
    fun allFailedOrEmptyIsFailed() {
        assertEquals(ScanStatus.FAILED, DeviceScanSummary.mergeEntry(app, emptyList()).status)
        assertEquals(
            ScanStatus.FAILED,
            DeviceScanSummary.mergeEntry(app, listOf(ScanResult.failed("/a/base.apk", "x"))).status
        )
    }

    @Test
    fun summaryResultCarriesLabelledFindingsAndActualAggregateSizes() {
        val entries = listOf(
            DeviceScanSummary.mergeEntry(app, listOf(infected("/a/base.apk", "Stalker.A"))),
            DeviceScanSummary.mergeEntry(app.copy(packageName = "com.ok", label = "Ok"), listOf(clean("/b/base.apk"))),
            DeviceScanSummary.mergeEntry(app.copy(packageName = "com.bad", label = "Bad"), emptyList())
        )
        val result = DeviceScanSummary.toScanResult(entries, durationMillis = 1234L, displayName = "Installed apps (3)")
        assertEquals(ScanStatus.THREATS_FOUND, result.status)
        assertFalse("unreadable app means the aggregate is incomplete", result.isComplete)
        assertEquals(1, result.threats.size)
        assertEquals("Calculator: Stalker.A", result.threats.single().name)
        assertEquals("com.evil.spy · sha256", result.threats.single().detail)
        assertEquals(1, result.engineWarnings.size)
        assertEquals(1234L, result.durationMillis)
        assertEquals(20L, result.fileSize)
        assertEquals(17L, result.bytesScanned)
        assertEquals("1 installed app(s) had incomplete APK coverage", result.errorMessage)
        assertTrue(result.partialScan)
        assertEquals(1, DeviceScanSummary.infectedCount(entries))
        assertEquals(1, DeviceScanSummary.flaggedCount(entries))
        assertEquals(1, DeviceScanSummary.failedCount(entries))
        assertEquals(1, DeviceScanSummary.incompleteCount(entries))
        assertEquals(1, DeviceScanSummary.cleanCount(entries))
    }

    @Test
    fun aggregatesGokXDiagnosticsWithoutTurningThemIntoFindings() {
        val results = listOf(
            clean("/a/base.apk").copy(
                gokxAssessment = GokXAssessment(
                    status = GokXAssessment.Status.UNCALIBRATED,
                    rawMse = 0.01f,
                    observedFeatureCount = 24,
                    evaluatedApkCount = 1
                )
            ),
            clean("/a/split.apk").copy(
                gokxAssessment = GokXAssessment(
                    status = GokXAssessment.Status.UNCALIBRATED,
                    rawMse = 0.03f,
                    observedFeatureCount = 48,
                    evaluatedApkCount = 1
                )
            )
        )
        val entry = DeviceScanSummary.mergeEntry(app, results)
        val summary = DeviceScanSummary.toScanResult(listOf(entry), 10L, "Installed apps")

        assertEquals(ScanStatus.CLEAN, entry.status)
        assertTrue(entry.threats.isEmpty())
        assertEquals(0.02f, summary.gokxAssessment?.rawMse!!, 0.000001f)
        assertFalse(summary.isInfected)
    }

    @Test
    fun restoresV24ZeroByteAggregateFromPersistedAppResults() {
        val oldSummary = ScanResult(
            status = ScanStatus.CLEAN,
            filePath = DeviceScanSummary.DEVICE_SCAN_RESULT_PATH,
            fileName = "Installed apps (2)",
            fileSize = 0L,
            bytesScanned = 0L
        )
        val entries = listOf(
            AppScanEntry("a", "A", ScanStatus.CLEAN, bytesScanned = 123L),
            AppScanEntry("b", "B", ScanStatus.CLEAN, bytesScanned = 456L)
        )

        val restored = DeviceScanSummary.restoreLegacyByteCount(oldSummary, entries)

        assertEquals(579L, restored?.bytesScanned)
        assertEquals(0L, oldSummary.bytesScanned)
        assertEquals(
            50L,
            DeviceScanSummary.restoreLegacyByteCount(oldSummary.copy(bytesScanned = 50L), entries)?.bytesScanned
        )
        assertEquals(
            0L,
            DeviceScanSummary.restoreLegacyByteCount(oldSummary.copy(filePath = "/a.apk"), entries)?.bytesScanned
        )
    }

    @Test
    fun packerMarkerIsVisibleButNotAnActionableInfection() {
        val entry = DeviceScanSummary.mergeEntry(
            app,
            listOf(
                ScanResult(
                    status = ScanStatus.THREATS_FOUND,
                    filePath = "/a/base.apk",
                    fileName = "base.apk",
                    fileSize = 10L,
                    bytesScanned = 10L,
                    threats = listOf(ThreatMatch("YARA", "Android_Packer_Jiagu"))
                ),
                ScanResult(
                    status = ScanStatus.THREATS_FOUND,
                    filePath = "/a/base.apk",
                    fileName = "base.apk",
                    fileSize = 10L,
                    bytesScanned = 10L,
                    threats = listOf(ThreatMatch("ClamAV", "Android.Packer.Jiagu"))
                )
            )
        )
        val summary = DeviceScanSummary.toScanResult(listOf(entry), 12L, "Installed apps (1)")
        assertTrue(entry.hasFindings)
        assertFalse(entry.isInfected)
        assertTrue(entry.hasPackerOnlyIndicators)
        assertEquals(1, DeviceScanSummary.flaggedCount(listOf(entry)))
        assertEquals(0, DeviceScanSummary.infectedCount(listOf(entry)))
        assertTrue(summary.hasFindings)
        assertFalse(summary.hasActionableThreats)
        assertTrue(summary.hasPackerOnlyIndicators)
        assertEquals(2, summary.threats.size)
    }

    @Test
    fun systemPackageFlagIsCarriedIntoScanResults() {
        // P0 emergency brake: the UI can only say "system app — no action" if the flag survives
        // the merge.
        val infectedResult = listOf(infected("/a/base.apk", "Stalker.A"))
        assertTrue(
            DeviceScanSummary.mergeEntry(app.copy(flags = InstalledApp.FLAG_SYSTEM), infectedResult).isSystemPackage
        )
        assertTrue(
            DeviceScanSummary.mergeEntry(app.copy(flags = InstalledApp.FLAG_UPDATED_SYSTEM_APP), infectedResult).isSystemPackage
        )
        assertFalse(DeviceScanSummary.mergeEntry(app, infectedResult).isSystemPackage)
    }

    @Test
    fun summaryWithNothingScannableIsFailedNotClean() {
        val entries = listOf(DeviceScanSummary.mergeEntry(app, emptyList()))
        val result = DeviceScanSummary.toScanResult(entries, 1L, "x")
        assertEquals(ScanStatus.FAILED, result.status)
        assertFalse(result.isComplete)
        assertNotNull(result.errorMessage)
    }

    @Test
    fun emptyDeviceIsCleanSummary() {
        val result = DeviceScanSummary.toScanResult(emptyList(), 1L, "x")
        assertEquals(ScanStatus.CLEAN, result.status)
        assertTrue(result.isComplete)
    }

    @Test
    fun mergeEntryPropagatesPartialScan_ALI18_EK2() {
        val entry = DeviceScanSummary.mergeEntry(
            app,
            listOf(
                clean("/a/base.apk"),
                ScanResult(
                    status = ScanStatus.CLEAN,
                    filePath = "/a/split.apk",
                    fileName = "split.apk",
                    fileSize = 10L,
                    sha256 = "x",
                    bytesScanned = 10L,
                    partialScan = true
                )
            )
        )
        assertEquals(ScanStatus.CLEAN, entry.status)
        assertTrue("split kismi tarandiysa girdi kismidir", entry.partialScan)

        val summary = DeviceScanSummary.toScanResult(listOf(entry), 1L, "x")
        assertTrue(summary.partialScan)
    }
}
