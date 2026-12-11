package org.xsecurity.scanner.edr

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import java.io.File

/** Fixed, privacy-preserving EDR lifecycle events; no package/window text is stored. */
enum class EdrDiagnosticCode(val throttleMillis: Long = 0L) {
    BEHAVIOR_SERVICE_STARTED,
    BEHAVIOR_FOREGROUND_START_FAILED,
    BEHAVIOR_SERVICE_START_REQUEST_FAILED,
    BEHAVIOR_SERVICE_STOPPED,
    BEHAVIOR_SERVICE_TIMEOUT,
    BEHAVIOR_BOOT_DEFERRED_ANDROID_15,
    APPOPS_UNSUPPORTED_API,
    APPOPS_MANAGER_UNAVAILABLE,
    APPOPS_LISTENER_STARTED,
    APPOPS_LISTENER_START_FAILED,
    APPOPS_LISTENER_STOPPED,
    APPOPS_EVENT_OBSERVED(throttleMillis = 60_000L),
    ACCESSIBILITY_CONNECTED,
    ACCESSIBILITY_EVENT_OBSERVED(throttleMillis = 60_000L),
    ACCESSIBILITY_INTERRUPTED,
    ACCESSIBILITY_DESTROYED
}

data class EdrDiagnosticRecord(
    val timestampMillis: Long,
    val code: EdrDiagnosticCode
)

/**
 * EDR uyarilarinin zaman damgalari: dashboard kartindaki "son 24 saatte kac
 * uyari" sayaci buradan beslenir. Ayrica kisisel icerik icermeyen, sinirli
 * lifecycle tani kayitlari da uygulamanin ozel depolamasinda tutulur.
 */
object EdrAlertStore {

    const val FILE_NAME = "edr-alerts.json"
    const val DIAGNOSTICS_FILE_NAME = "edr-diagnostics.json"

    /** Son 24 saat penceresi (kart bu aralikta sayar). */
    const val WINDOW_MILLIS = 24L * 60L * 60L * 1000L

    /** Kalici dosya ust siniri; fazlasi en eskiden budanir. */
    const val MAX_ALERTS = 200
    const val MAX_DIAGNOSTICS = 100

    private val lock = Any()

    private val _count24h = MutableStateFlow(0)
    val count24h: StateFlow<Int> = _count24h.asStateFlow()

    private val diagnosticsLock = Any()
    private val _diagnostics = MutableStateFlow<List<EdrDiagnosticRecord>>(emptyList())
    val diagnostics: StateFlow<List<EdrDiagnosticRecord>> = _diagnostics.asStateFlow()

    fun file(context: Context): File = File(context.filesDir, FILE_NAME)

    fun diagnosticsFile(context: Context): File = File(context.filesDir, DIAGNOSTICS_FILE_NAME)

    fun restore(context: Context) {
        restore(File(context.filesDir, FILE_NAME), System.currentTimeMillis())
        restoreDiagnostics(diagnosticsFile(context))
    }

    fun restoreDiagnostics(file: File) {
        synchronized(diagnosticsLock) {
            _diagnostics.value = loadDiagnostics(file)
        }
    }

    /** Store a fixed event code only; callers must never pass package or window content. */
    fun recordDiagnostic(context: Context, code: EdrDiagnosticCode) {
        recordDiagnostic(diagnosticsFile(context), code, System.currentTimeMillis())
    }

    fun recordDiagnostic(file: File, code: EdrDiagnosticCode, now: Long) {
        synchronized(diagnosticsLock) {
            val current = loadDiagnostics(file)
            val updated = appendDiagnostic(current, code, now)
            if (updated == current) {
                _diagnostics.value = current
                return
            }
            persistDiagnosticsQuietly(file, updated)
            _diagnostics.value = updated
        }
    }

    fun clearDiagnostics(context: Context) {
        synchronized(diagnosticsLock) {
            val file = diagnosticsFile(context)
            runCatching { file.delete() }
            runCatching { File(file.parentFile, file.name + ".tmp").delete() }
            _diagnostics.value = emptyList()
        }
    }

    /** Pure, bounded append with event-specific rate limiting. */
    fun appendDiagnostic(
        records: List<EdrDiagnosticRecord>,
        code: EdrDiagnosticCode,
        now: Long
    ): List<EdrDiagnosticRecord> {
        val throttle = code.throttleMillis
        val last = records.lastOrNull { it.code == code }
        if (throttle > 0L && last != null && now - last.timestampMillis < throttle) return records
        return (records + EdrDiagnosticRecord(now, code)).takeLast(MAX_DIAGNOSTICS)
    }

    fun encodeDiagnostics(records: List<EdrDiagnosticRecord>): String {
        val array = JSONArray()
        records.takeLast(MAX_DIAGNOSTICS).forEach { record ->
            array.put(
                org.json.JSONObject()
                    .put("timestampMillis", record.timestampMillis)
                    .put("code", record.code.name)
            )
        }
        return array.toString()
    }

    fun decodeDiagnostics(raw: String): List<EdrDiagnosticRecord> {
        val array = JSONArray(raw)
        val records = ArrayList<EdrDiagnosticRecord>(array.length())
        for (index in 0 until array.length()) {
            val item = array.optJSONObject(index) ?: continue
            val timestamp = item.optLong("timestampMillis", Long.MIN_VALUE)
            val code = runCatching {
                EdrDiagnosticCode.valueOf(item.optString("code"))
            }.getOrNull() ?: continue
            if (timestamp != Long.MIN_VALUE) records += EdrDiagnosticRecord(timestamp, code)
        }
        return records.takeLast(MAX_DIAGNOSTICS)
    }

    fun restore(file: File, now: Long) {
        synchronized(lock) {
            val timestamps = prune(load(file), now - WINDOW_MILLIS)
            persistQuietly(file, timestamps)
            _count24h.value = countWithin(timestamps, now - WINDOW_MILLIS)
        }
    }

    fun record(context: Context) {
        record(File(context.filesDir, FILE_NAME), System.currentTimeMillis())
    }

    fun record(file: File, now: Long) {
        synchronized(lock) {
            val timestamps = (load(file) + now).takeLast(MAX_ALERTS)
            val pruned = prune(timestamps, now - WINDOW_MILLIS)
            persistQuietly(file, pruned)
            _count24h.value = countWithin(pruned, now - WINDOW_MILLIS)
        }
    }

    /** Saf: pencere disindaki damgalari atar (siralamayi korur). */
    fun prune(timestamps: List<Long>, cutoff: Long): List<Long> =
        timestamps.filter { it >= cutoff }.takeLast(MAX_ALERTS)

    /** Saf: pencere icindeki damga sayisi. */
    fun countWithin(timestamps: List<Long>, cutoff: Long): Int =
        timestamps.count { it >= cutoff }

    fun encode(timestamps: List<Long>): String {
        val array = JSONArray()
        timestamps.forEach { array.put(it) }
        return array.toString()
    }

    fun decode(raw: String): List<Long> {
        val array = JSONArray(raw)
        val out = ArrayList<Long>(array.length())
        for (i in 0 until array.length()) {
            out += array.optLong(i, Long.MIN_VALUE)
        }
        return out.filter { it != Long.MIN_VALUE }
    }

    private fun loadDiagnostics(file: File): List<EdrDiagnosticRecord> {
        if (!file.isFile) return emptyList()
        return runCatching { decodeDiagnostics(file.readText()) }.getOrDefault(emptyList())
    }

    private fun persistDiagnosticsQuietly(file: File, records: List<EdrDiagnosticRecord>) {
        try {
            val directory = file.parentFile
            if (directory != null && !directory.isDirectory) directory.mkdirs()
            val temp = File(directory, file.name + ".tmp")
            temp.writeText(encodeDiagnostics(records))
            if (!temp.renameTo(file)) {
                if (file.exists()) file.delete()
                if (!temp.renameTo(file)) temp.copyTo(file, overwrite = true)
            }
        } catch (_: Exception) {
            // Diagnostic persistence must never break scanning or service startup.
        }
    }

    private fun load(file: File): List<Long> {
        if (!file.isFile) return emptyList()
        return runCatching { decode(file.readText()) }.getOrDefault(emptyList())
    }

    private fun persistQuietly(file: File, timestamps: List<Long>) {
        try {
            val directory = file.parentFile
            if (directory != null && !directory.isDirectory) directory.mkdirs()
            val tmp = File(directory, file.name + ".tmp")
            tmp.writeText(encode(timestamps))
            if (!tmp.renameTo(file)) {
                if (file.exists()) file.delete()
                if (!tmp.renameTo(file)) tmp.copyTo(file, overwrite = true)
            }
        } catch (_: Exception) {
            // Sayac kaliciligi kritik degil; bellek-ici deger gecerli kalir.
        }
    }
}
