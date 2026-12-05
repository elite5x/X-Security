package org.xsecurity.scanner.securitylog

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

class SecurityEventLogTest {
    private lateinit var directory: File

    @Before
    fun setUp() {
        directory = Files.createTempDirectory("xsec-security-events-").toFile()
        SecurityEventLog.clear(directory)
    }

    private fun event(
        timestamp: Long,
        packageName: String = "com.example.camera",
        sensor: SecuritySensor = SecuritySensor.CAMERA,
        foreground: Boolean? = true,
        screenInteractive: Boolean = true,
        suspicious: Boolean = false
    ) = SecurityEventLogEntry(
        timestampMillis = timestamp,
        packageName = packageName,
        sensor = sensor,
        appForeground = foreground,
        screenInteractive = screenInteractive,
        suspicious = suspicious
    )

    @Test
    fun recordsAreDailyJsonlAndRoundTripOnlyAllowListedFields() {
        val timestamp = 1_791_208_800_000L // 2026-10-05 UTC
        val original = event(
            timestamp = timestamp,
            sensor = SecuritySensor.MICROPHONE,
            foreground = null,
            screenInteractive = false,
            suspicious = true
        )

        assertTrue(SecurityEventLog.record(directory, original, timestamp))

        val dailyFile = SecurityEventLog.fileFor(directory, timestamp)
        assertEquals("security-events-2026-10-05.jsonl", dailyFile.name)
        assertTrue(dailyFile.isFile)
        assertEquals(original, SecurityEventLog.decode(dailyFile.readLines().single()))
        assertTrue(dailyFile.readText().contains("MICROPHONE"))
        assertFalse(dailyFile.readText().contains("message"))
        assertFalse(dailyFile.readText().contains("path"))
        assertEquals(listOf(original), SecurityEventLog.restore(directory, timestamp))
    }

    @Test
    fun retentionIsRolling49DaysAndDropsFutureOrExpiredRecords() {
        val now = 1_791_208_800_000L
        val cutoff = now - SecurityEventLog.RETENTION_MILLIS
        val expired = event(cutoff - 1L)
        val staleDay = event(cutoff - 24L * 60L * 60L * 1000L)
        val atCutoff = event(cutoff, sensor = SecuritySensor.MICROPHONE)
        val current = event(now, suspicious = true)
        val future = event(now + 1L, packageName = "com.example.future")
        writeEvents(expired, staleDay, atCutoff, current, future)

        val restored = SecurityEventLog.restore(directory, now)

        assertEquals(listOf(current, atCutoff), restored)
        assertFalse(restored.contains(expired))
        assertFalse(SecurityEventLog.fileFor(directory, staleDay.timestampMillis).exists())
        val currentDay = SecurityEventLog.fileFor(directory, now)
        assertEquals(listOf(current), currentDay.readLines().mapNotNull(SecurityEventLog::decode))
    }

    @Test
    fun dailyFileUsesUtcAndSplitsAtMidnight() {
        val justBeforeMidnight = 1_791_244_799_999L // 2026-10-05 23:59:59.999 UTC
        val justAfterMidnight = justBeforeMidnight + 1L

        assertTrue(
            SecurityEventLog.fileNameFor(justBeforeMidnight) !=
                SecurityEventLog.fileNameFor(justAfterMidnight)
        )
        assertTrue(SecurityEventLog.record(directory, event(justBeforeMidnight), justAfterMidnight))
        assertTrue(SecurityEventLog.record(directory, event(justAfterMidnight), justAfterMidnight))
        assertEquals(2, directory.listFiles().orEmpty().count { it.extension == "jsonl" })
    }

    @Test
    fun enforcesPerDayCapByKeepingNewestEvents() {
        val timestamp = 1_791_208_800_000L
        val existing = (0 until SecurityEventLog.MAX_DAILY_RECORDS).map { index ->
            event(timestamp - (SecurityEventLog.MAX_DAILY_RECORDS - index).toLong())
        }
        val file = SecurityEventLog.fileFor(directory, timestamp)
        directory.mkdirs()
        file.writeText(existing.joinToString(separator = "\n", postfix = "\n", transform = SecurityEventLog::encode))

        val newest = event(timestamp)
        assertTrue(SecurityEventLog.record(directory, newest, timestamp))

        val stored = file.readLines().mapNotNull(SecurityEventLog::decode)
        assertEquals(SecurityEventLog.MAX_DAILY_RECORDS, stored.size)
        assertEquals(existing[1], stored.first())
        assertEquals(newest, stored.last())
    }

    @Test
    fun rejectsInvalidPackageNamesAndMalformedLines() {
        val now = 1_791_208_800_000L
        assertFalse(SecurityEventLog.record(directory, event(now, packageName = "../../private"), now))
        assertFalse(SecurityEventLog.record(directory, event(now + 1L), now))
        assertNull(SecurityEventLog.decode("not-json"))
        assertNull(SecurityEventLog.decode("{\"type\":\"UNKNOWN\"}"))
    }

    @Test
    fun clearRemovesManagedFilesAndState() {
        val timestamp = 1_791_208_800_000L
        assertTrue(SecurityEventLog.record(directory, event(timestamp), timestamp))
        assertTrue(SecurityEventLog.events.value.isNotEmpty())

        assertTrue(SecurityEventLog.clear(directory))

        assertTrue(SecurityEventLog.events.value.isEmpty())
        assertTrue(directory.listFiles().isNullOrEmpty())
    }

    private fun writeEvents(vararg entries: SecurityEventLogEntry) {
        entries.groupBy { SecurityEventLog.fileFor(directory, it.timestampMillis) }
            .forEach { (file, grouped) ->
                file.parentFile?.mkdirs()
                file.writeText(grouped.joinToString(separator = "\n", postfix = "\n", transform = SecurityEventLog::encode))
            }
    }
}
