package org.xsecurity.scanner.securitylog

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/** The sensor type is an allow-listed code, never arbitrary LogCat text. */
enum class SecuritySensor { CAMERA, MICROPHONE }

/**
 * Privacy-minimized event observed by X-Security's AppOps listener.
 * No media, screen text, file path, or app label is stored.
 */
data class SecurityEventLogEntry(
    val timestampMillis: Long,
    val packageName: String,
    val sensor: SecuritySensor,
    /** null means Android did not expose enough process state to classify it. */
    val appForeground: Boolean?,
    val screenInteractive: Boolean,
    val suspicious: Boolean
)

/**
 * Private, daily JSONL security-event journal. Records are written under the app's private
 * files directory, bucketed by UTC day, fsynced, and pruned to a rolling 49 * 24 hour window.
 * The AppOps listener only supplies the events Android makes visible to this app; this is not
 * device-wide telemetry.
 */
object SecurityEventLog {
    const val DIRECTORY_NAME = "security-events"
    const val RETENTION_DAYS = 49
    const val RETENTION_MILLIS = RETENTION_DAYS * 24L * 60L * 60L * 1000L
    /** Protects storage from a runaway event source while retaining a generous daily history. */
    const val MAX_DAILY_RECORDS = 1_000

    private const val FILE_PREFIX = "security-events-"
    private const val FILE_SUFFIX = ".jsonl"
    private const val EVENT_TYPE = "SENSOR_ACCESS"
    private val dailyFilePattern = Regex("^security-events-\\d{4}-\\d{2}-\\d{2}\\.jsonl$")
    private val packageNamePattern = Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+")
    private val dayFormatter = DateTimeFormatter.ISO_LOCAL_DATE
    private val lock = Any()
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _events = MutableStateFlow<List<SecurityEventLogEntry>>(emptyList())

    /** Newest first. The flow is process-local; the daily files are the durable source. */
    val events: StateFlow<List<SecurityEventLogEntry>> = _events.asStateFlow()

    fun directory(context: Context): File =
        File(context.applicationContext.filesDir, DIRECTORY_NAME)

    /** Loads and prunes off the UI thread. */
    fun restore(context: Context) {
        val target = directory(context)
        ioScope.launch { restore(target, System.currentTimeMillis()) }
    }

    /** Records off the callback/UI thread; failed storage never blocks the security alert. */
    fun record(context: Context, entry: SecurityEventLogEntry) {
        val target = directory(context)
        ioScope.launch { record(target, entry, System.currentTimeMillis()) }
    }

    /** Clears only this journal's managed daily files, off the UI thread. */
    fun clear(context: Context) {
        val target = directory(context)
        ioScope.launch { clear(target) }
    }

    /** Synchronous seams are also used by the JVM unit tests. */
    fun restore(directory: File, nowMillis: Long): List<SecurityEventLogEntry> =
        synchronized(lock) {
            val result = pruneAndLoad(directory, nowMillis)
            _events.value = result.first
            result.first
        }

    /** Returns false if a file could not be pruned; callers may retry later. */
    fun pruneExpired(directory: File, nowMillis: Long): Boolean = synchronized(lock) {
        val (loaded, succeeded) = pruneAndLoad(directory, nowMillis)
        _events.value = loaded
        succeeded
    }

    /** Context overload for retention workers. */
    fun pruneExpired(context: Context, nowMillis: Long): Boolean =
        pruneExpired(directory(context), nowMillis)

    /**
     * Synchronously persists one event. Returns false for invalid/out-of-window data or I/O
     * failure. Sensor events are written only after the caller's trust and AppOps checks.
     */
    fun record(directory: File, entry: SecurityEventLogEntry, nowMillis: Long): Boolean =
        synchronized(lock) {
            if (!isValid(entry) || !isWithinRetention(entry.timestampMillis, nowMillis)) return@synchronized false
            if (!directory.isDirectory && !directory.mkdirs()) return@synchronized false
            if (!pruneExpiredBoundaryFiles(directory, nowMillis)) return@synchronized false

            val target = fileFor(directory, entry.timestampMillis)
            val rawLines = readLines(target)
            val existing = rawLines.mapNotNull(::decode)
                .filter { isValid(it) && isWithinRetention(it.timestampMillis, nowMillis) }
                .filter { fileNameFor(it.timestampMillis) == target.name }
                .sortedBy { it.timestampMillis }
            val updated = (existing + entry).sortedBy { it.timestampMillis }
            val persisted = if (updated.size > MAX_DAILY_RECORDS) {
                writeAtomically(target, updated.takeLast(MAX_DAILY_RECORDS))
            } else if (
                rawLines == existing.map(::encode) &&
                existing.size < MAX_DAILY_RECORDS &&
                (existing.lastOrNull()?.timestampMillis ?: Long.MIN_VALUE) <= entry.timestampMillis
            ) {
                appendAndSync(target, encode(entry))
            } else {
                writeAtomically(target, updated)
            }
            if (!persisted) return@synchronized false

            val cutoff = cutoffFor(nowMillis)
            _events.value = (
                _events.value.filter { fileNameFor(it.timestampMillis) != target.name } + updated
            )
                .filter { it.timestampMillis >= cutoff && it.timestampMillis <= nowMillis }
                .sortedByDescending { it.timestampMillis }
            true
        }

    fun clear(directory: File): Boolean = synchronized(lock) {
        var success = true
        directory.listFiles().orEmpty()
            .filter { isManagedFile(it.name) || it.name.endsWith("$FILE_SUFFIX.tmp") }
            .forEach { file ->
                if (file.exists() && !file.delete() && file.exists()) success = false
            }
        if (directory.isDirectory && directory.listFiles().isNullOrEmpty()) {
            directory.delete()
        }
        _events.value = emptyList()
        success
    }

    fun fileFor(directory: File, timestampMillis: Long): File =
        File(directory, fileNameFor(timestampMillis))

    fun fileNameFor(timestampMillis: Long): String =
        "$FILE_PREFIX${utcDate(timestampMillis).format(dayFormatter)}$FILE_SUFFIX"

    /** Stable JSON line codec. Unknown fields are ignored for forward compatibility. */
    fun encode(entry: SecurityEventLogEntry): String = JSONObject()
        .put("type", EVENT_TYPE)
        .put("timestamp", entry.timestampMillis)
        .put("package", entry.packageName)
        .put("sensor", entry.sensor.name)
        .put("foreground", entry.appForeground ?: JSONObject.NULL)
        .put("screenInteractive", entry.screenInteractive)
        .put("suspicious", entry.suspicious)
        .toString()

    fun decode(raw: String): SecurityEventLogEntry? {
        return try {
            val json = JSONObject(raw)
            if (json.optString("type") != EVENT_TYPE) return null
            val packageName = json.optString("package")
            if (!packageNamePattern.matches(packageName)) return null
            val sensor = runCatching { SecuritySensor.valueOf(json.getString("sensor")) }.getOrNull() ?: return null
            val foreground = if (json.isNull("foreground")) null else json.getBoolean("foreground")
            SecurityEventLogEntry(
                timestampMillis = json.getLong("timestamp"),
                packageName = packageName,
                sensor = sensor,
                appForeground = foreground,
                screenInteractive = json.getBoolean("screenInteractive"),
                suspicious = json.getBoolean("suspicious")
            ).takeIf(::isValid)
        } catch (_: Exception) {
            null
        }
    }

    private fun pruneAndLoad(directory: File, nowMillis: Long): Pair<List<SecurityEventLogEntry>, Boolean> {
        if (!directory.isDirectory) {
            _events.value = emptyList()
            return emptyList<SecurityEventLogEntry>() to true
        }

        val cutoff = cutoffFor(nowMillis)
        val all = ArrayList<SecurityEventLogEntry>()
        var success = true
        directory.listFiles().orEmpty()
            .filter { it.name.endsWith("$FILE_SUFFIX.tmp") }
            .forEach { temporary ->
                if (temporary.exists() && !temporary.delete() && temporary.exists()) success = false
            }
        val files = directory.listFiles().orEmpty().filter { isManagedFile(it.name) }
        for (file in files) {
            val originalLines = readLines(file)
            val kept = originalLines.mapNotNull(::decode)
                .filter { isValid(it) && it.timestampMillis >= cutoff && it.timestampMillis <= nowMillis }
                .filter { fileNameFor(it.timestampMillis) == file.name }
                .sortedBy { it.timestampMillis }
                .takeLast(MAX_DAILY_RECORDS)
            all += kept

            val canonicalLines = kept.map(::encode)
            when {
                kept.isEmpty() -> {
                    if (file.exists() && !file.delete() && file.exists()) success = false
                }
                originalLines != canonicalLines -> {
                    if (!writeAtomically(file, kept)) success = false
                }
            }
        }
        val loaded = all.sortedByDescending { it.timestampMillis }
        return loaded to success
    }

    /** Quickly removes expired daily files on each append; the worker performs full pruning daily. */
    private fun pruneExpiredBoundaryFiles(directory: File, nowMillis: Long): Boolean {
        val cutoff = cutoffFor(nowMillis)
        val cutoffDate = utcDate(cutoff)
        var success = true
        directory.listFiles().orEmpty()
            .filter { it.name.endsWith("$FILE_SUFFIX.tmp") }
            .forEach { temporary ->
                if (temporary.exists() && !temporary.delete() && temporary.exists()) success = false
            }
        val files = directory.listFiles().orEmpty().filter { isManagedFile(it.name) }
        for (file in files) {
            val date = dateFromFileName(file.name) ?: continue
            when {
                date < cutoffDate -> {
                    if (file.exists() && !file.delete() && file.exists()) success = false
                }
                date == cutoffDate -> {
                    val originalLines = readLines(file)
                    val kept = originalLines.mapNotNull(::decode)
                        .filter { isValid(it) && it.timestampMillis >= cutoff && it.timestampMillis <= nowMillis }
                        .filter { fileNameFor(it.timestampMillis) == file.name }
                        .sortedBy { it.timestampMillis }
                        .takeLast(MAX_DAILY_RECORDS)
                    when {
                        kept.isEmpty() -> {
                            if (file.exists() && !file.delete() && file.exists()) success = false
                        }
                        originalLines != kept.map(::encode) -> {
                            if (!writeAtomically(file, kept)) success = false
                        }
                    }
                }
            }
        }
        return success
    }

    private fun isWithinRetention(timestampMillis: Long, nowMillis: Long): Boolean =
        timestampMillis >= cutoffFor(nowMillis) && timestampMillis <= nowMillis

    private fun cutoffFor(nowMillis: Long): Long =
        if (nowMillis < Long.MIN_VALUE + RETENTION_MILLIS) Long.MIN_VALUE
        else nowMillis - RETENTION_MILLIS

    private fun isValid(entry: SecurityEventLogEntry): Boolean =
        entry.timestampMillis >= 0L &&
            packageNamePattern.matches(entry.packageName) &&
            entry.packageName.length <= 255

    private fun appendAndSync(file: File, line: String): Boolean = try {
        val bytes = (line + "\n").toByteArray(StandardCharsets.UTF_8)
        FileOutputStream(file, true).use { stream ->
            stream.write(bytes)
            stream.fd.sync()
        }
        true
    } catch (_: Exception) {
        false
    }

    private fun writeAtomically(file: File, entries: List<SecurityEventLogEntry>): Boolean {
        return try {
            val parent = file.parentFile ?: return false
            if (!parent.isDirectory && !parent.mkdirs()) return false
            val temporary = File(parent, file.name + ".tmp")
            val payload = entries.joinToString(separator = "\n", postfix = "\n") { encode(it) }
                .toByteArray(StandardCharsets.UTF_8)
            FileOutputStream(temporary).use { stream ->
                stream.write(payload)
                stream.fd.sync()
            }
            try {
                Files.move(
                    temporary.toPath(),
                    file.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            } catch (_: Exception) {
                Files.move(temporary.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun readLines(file: File): List<String> = try {
        if (file.isFile) file.readLines(StandardCharsets.UTF_8) else emptyList()
    } catch (_: Exception) {
        emptyList()
    }

    private fun isManagedFile(name: String): Boolean = dailyFilePattern.matches(name)

    private fun dateFromFileName(name: String): LocalDate? {
        if (!isManagedFile(name)) return null
        val dateText = name.removePrefix(FILE_PREFIX).removeSuffix(FILE_SUFFIX)
        return runCatching { LocalDate.parse(dateText, dayFormatter) }.getOrNull()
    }

    private fun utcDate(timestampMillis: Long): LocalDate =
        Instant.ofEpochMilli(timestampMillis).atZone(ZoneOffset.UTC).toLocalDate()
}
