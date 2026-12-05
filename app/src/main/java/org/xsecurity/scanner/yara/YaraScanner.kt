package org.xsecurity.scanner.yara

import org.json.JSONObject
import org.revengi.abhi.yarax.Compiler as YaraXCompiler
import org.revengi.abhi.yarax.Rules as YaraXRules
import org.revengi.abhi.yarax.Scanner as YaraXScanner
import org.xsecurity.scanner.engine.ApkContentScanner
import org.xsecurity.scanner.matcher.BytePattern
import org.xsecurity.scanner.matcher.BytePatternMatcher
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException

private const val NATIVE_SCAN_TIMEOUT_SECONDS = 20

/**
 * YARA kurallarini dosya iceriginde arar ve `condition:` bloğunu değerlendirir.
 *
 * Eski `YaraMatcher` iki sey yapiyordu: (1) dosyanin ilk 8 MB'ini belleğe alip
 * yalnizca orada ariyordu, (2) `condition:` i hiç görmeyip "TUM stringler eslesmeli"
 * diyordu. Ikincisi gercek kural tabaninda (genelde `any of them`) neredeyse hic
 * eslesme uretmez; birincisi ise 8 MB sonrasi korumasiz birakirdi.
 *
 * Bu surum ayrica **cok kaynakli** taramayi destekler: [matchBundle] ayni derlenmis
 * kural setini dosyanin ham baytlari VE ZIP girdilerinin acilmis icerigi uzerinde
 * calistirir. YARA semantiginde kosul dosya-duzeyli oldugundan, eslesen dizgi
 * kumeleri birlestirilir ve `condition:` **bir kez** degerlendirilir — boylece ham
 * baytta ve dex icinde ayri ayri eslesen dizgiler `all of them` kosulunu birlikte
 * tatmin edebilir (gercek YARA davranisiyla uyumlu).
 */
class YaraScanner(
    private val chunkSize: Int = BytePatternMatcher.DEFAULT_CHUNK_SIZE,
    private val maxBytesToScan: Long = BytePatternMatcher.DEFAULT_MAX_BYTES_TO_SCAN
) {

    class Match(
        val ruleName: String,
        val strings: List<String>,
        val approximate: Boolean,
        val description: String?
    )

    class Outcome(
        val matches: List<Match>,
        val scannedBytes: Long,
        val truncated: Boolean,
        val patterns: Int,
        val droppedPatterns: Int,
        /** Kaynak-basi (tek ZIP girdisi) okuma hatalari; rapora uyari olarak tasınır. */
        val warnings: List<String> = emptyList()
    ) {
        val isEmpty: Boolean get() = matches.isEmpty()
    }

    /**
     * Bir kural setinin taranabilir hali. Kurallar -> kalip derlemesi pahali oldugundan
     * ([ApkContentScanner] ile tek dosya icin bircok akis taranirken) bir kez yapilir.
     */
    internal class NativeCompileProblem(
        val ruleName: String,
        val message: String
    )

    class Compiled internal constructor(
        internal val rules: List<YaraRule>,
        internal val patterns: List<BytePattern>,
        internal val patternRule: List<Int>,
        internal val patternString: List<Int>,
        internal val matcher: BytePatternMatcher,
        internal val nativeRules: YaraXRules?,
        internal val nativeRuleToRuleIndex: Map<String, Int>,
        internal val nativeCompileProblems: List<NativeCompileProblem>,
        val patternCount: Int
    ) : AutoCloseable {
        override fun close() {
            runCatching { nativeRules?.close() }
        }
    }

    /** Compile simple patterns locally; delegate advanced strings and native-only conditions to YARA-X. */
    fun compile(rules: List<YaraRule>): Compiled {
        val nativeCandidates = rules.indices.filter {
            rules[it].nativeStringSection != null || rules[it].nativeCondition != null
        }
        val nativeProblems = ArrayList<NativeCompileProblem>()
        val nativeNameToSourceIndex = LinkedHashMap<String, Int>()
        var nativeRuleSet: YaraXRules? = null

        if (nativeCandidates.isNotEmpty()) {
            val compiler = try {
                YaraXCompiler()
            } catch (error: Exception) {
                nativeCandidates.forEach { index ->
                    nativeProblems += NativeCompileProblem(
                        rules[index].name,
                        "YARA-X JNI unavailable: ${error.message ?: error.javaClass.simpleName}"
                    )
                }
                null
            } catch (error: LinkageError) {
                nativeCandidates.forEach { index ->
                    nativeProblems += NativeCompileProblem(
                        rules[index].name,
                        "YARA-X JNI unavailable: ${error.message ?: error.javaClass.simpleName}"
                    )
                }
                null
            }

            if (compiler != null) {
                try {
                    for (sourceIndex in nativeCandidates) {
                        val rule = rules[sourceIndex]
                        val internalName = "xsec_native_pattern_$sourceIndex"
                        val source = nativePatternRule(
                            internalName,
                            rule.nativeStringSection!!,
                            rule.nativeCondition
                        )
                        val diagnostic = try {
                            compiler.addSource(source)
                        } catch (error: Exception) {
                            error.message ?: error.javaClass.simpleName
                        } catch (error: LinkageError) {
                            error.message ?: error.javaClass.simpleName
                        }
                        if (diagnostic.isNullOrBlank()) {
                            nativeNameToSourceIndex[internalName] = sourceIndex
                        } else {
                            nativeProblems += NativeCompileProblem(
                                rule.name,
                                "YARA-X rejected native rule source: ${diagnostic.oneLine()}"
                            )
                        }
                    }

                    if (nativeNameToSourceIndex.isNotEmpty()) {
                        nativeRuleSet = compiler.build()
                    }
                } catch (error: Exception) {
                    val failedNames = nativeNameToSourceIndex.values.map { rules[it].name }
                    nativeNameToSourceIndex.clear()
                    nativeRuleSet = null
                    failedNames.forEach { name ->
                        nativeProblems += NativeCompileProblem(
                            name,
                            "YARA-X could not build native rules: ${error.message ?: error.javaClass.simpleName}"
                        )
                    }
                } catch (error: LinkageError) {
                    val failedNames = nativeNameToSourceIndex.values.map { rules[it].name }
                    nativeNameToSourceIndex.clear()
                    nativeRuleSet = null
                    failedNames.forEach { name ->
                        nativeProblems += NativeCompileProblem(
                            name,
                            "YARA-X JNI unavailable: ${error.message ?: error.javaClass.simpleName}"
                        )
                    }
                } finally {
                    runCatching { compiler.close() }
                }
            }
        }

        val activeSourceIndices = rules.indices.filter { index ->
            val rule = rules[index]
            (rule.nativeStringSection == null && rule.nativeCondition == null) ||
                nativeNameToSourceIndex.containsValue(index)
        }
        val activeIndexBySource = activeSourceIndices.withIndex().associate { it.value to it.index }
        val activeRules = activeSourceIndices.map { rules[it] }
        val nativeRuleToRuleIndex = nativeNameToSourceIndex.mapNotNull { (name, sourceIndex) ->
            activeIndexBySource[sourceIndex]?.let { name to it }
        }.toMap()

        val patterns = ArrayList<BytePattern>()
        val patternRule = ArrayList<Int>()
        val patternString = ArrayList<Int>()
        for (ruleIndex in activeRules.indices) {
            val rule = activeRules[ruleIndex]
            // Any rule with a YARA-X string section is matched wholly by the native engine;
            // mixing Kotlin's approximate patterns into it could change modifier semantics.
            if (rule.nativeStringSection != null) continue
            for (stringIndex in rule.strings.indices) {
                val declaration = rule.strings[stringIndex]
                for (variant in declaration.variants()) {
                    val id = patterns.size
                    patterns += BytePattern(
                        id = id,
                        bytes = variant.bytes,
                        mask = variant.mask,
                        ignoreCase = declaration.ignoreCase()
                    )
                    patternRule += ruleIndex
                    patternString += stringIndex
                }
            }
        }
        val matcher = BytePatternMatcher(patterns, chunkSize, maxBytesToScan)
        val patternCount = activeRules.sumOf { rule ->
            if (rule.nativeStringSection != null) rule.stringIdentifiers.size
            else rule.strings.sumOf { it.variants().size }
        }
        return Compiled(
            activeRules,
            patterns,
            patternRule,
            patternString,
            matcher,
            nativeRuleSet,
            nativeRuleToRuleIndex,
            nativeProblems,
            patternCount
        )
    }

    private fun nativePatternRule(
        name: String,
        stringsSection: String,
        condition: String?
    ): String = "rule $name {\nstrings:\n$stringsSection\ncondition:\n${condition ?: "any of them"}\n}\n"

    private fun String.oneLine(limit: Int = 400): String =
        replace(Regex("\\s+"), " ").trim().take(limit)

    /** Tek dosyayi (yalnizca ham baytlarini) tarar — geriye donusum-uyumlu kisa yol. */
    fun match(file: File, rules: List<YaraRule>, onBytes: (Long) -> Unit = {}): Outcome {
        if (rules.isEmpty() || !file.isFile) {
            return Outcome(emptyList(), 0L, truncated = false, patterns = 0, droppedPatterns = 0)
        }
        val compiled = compile(rules)
        return try {
            matchBundle(compiled, file, emptyList(), 0L, onBytes)
        } finally {
            compiled.close()
        }
    }

    /**
     * Ham dosya + ZIP girdileri icin birlesik tarama.
     *
     * @param entryBudget ZIP girdilerinin acilmis toplami icin butce (bayt). Her girdi
     *   en fazla kalan butce kadar okunur; butce biterse kalan girdiler atlanir ve
     *   `truncated` bayragi set edilir.
     */
    fun matchBundle(
        compiled: Compiled,
        file: File,
        entrySources: List<ApkContentScanner.EntrySource>,
        entryBudget: Long,
        onBytes: (Long) -> Unit = {}
    ): Outcome {
        if (compiled.rules.isEmpty() || !file.isFile) {
            return Outcome(
                emptyList(),
                0L,
                truncated = false,
                patterns = compiled.patternCount,
                droppedPatterns = compiled.matcher.unusablePatternCount
            )
        }
        if (compiled.patterns.isEmpty() && compiled.nativeRules == null) {
            return Outcome(
                matches = emptyList(),
                scannedBytes = 0L,
                truncated = false,
                patterns = compiled.patternCount,
                droppedPatterns = compiled.matcher.unusablePatternCount
            )
        }

        val warnings = ArrayList<String>()
        val matchedPerRule = Array(compiled.rules.size) { HashSet<String>() }
        val nativeConditionMatches = HashSet<Int>()
        var rawScanned = 0L
        var entriesScanned = 0L
        var truncated = false
        var nativeScanFailed = false
        var budget = entryBudget.coerceAtLeast(0L)
        val nativeScanner = if (compiled.nativeRules != null) {
            try {
                createNativeScanner(compiled.nativeRules)
            } catch (error: Exception) {
                warnings += "YARA-X scanner unavailable: ${error.message ?: error.javaClass.simpleName}."
                null
            } catch (error: LinkageError) {
                warnings += "YARA-X JNI unavailable: ${error.message ?: error.javaClass.simpleName}."
                null
            }
        } else {
            null
        }
        if (compiled.nativeRules != null && nativeScanner == null) {
            truncated = true
            nativeScanFailed = true
        }

        try {
            // Native scans use the same byte ceiling as the Kotlin matcher. Scanning a path
            // lets YARA-X mmap large inputs instead of copying a whole APK into the managed heap.
            if (nativeScanner != null) {
                try {
                    collectNativeMatches(
                        nativeScanner.scanFile(file.absolutePath),
                        compiled,
                        matchedPerRule,
                        nativeConditionMatches
                    )
                    rawScanned = minOf(file.length(), maxBytesToScan)
                    onBytes(rawScanned)
                    if (file.length() > maxBytesToScan) truncated = true
                } catch (error: Exception) {
                    warnings += "YARA-X raw-file scan failed (${error.message ?: error.javaClass.simpleName})."
                    truncated = true
                    nativeScanFailed = true
                } catch (error: LinkageError) {
                    warnings += "YARA-X raw-file scan unavailable (${error.message ?: error.javaClass.simpleName})."
                    truncated = true
                    nativeScanFailed = true
                }
            }

            // The Kotlin path remains streaming for basic patterns. Advanced-modifier rules
            // are excluded from it and evaluated by YARA-X; matching string IDs are combined.
            if (!compiled.matcher.isEmpty) {
                file.inputStream().buffered().use { stream ->
                    val scan = compiled.matcher.scan(
                        stream,
                        maxPositionsPerId = 0,
                        onBytesConsumed = { consumed ->
                            rawScanned = maxOf(rawScanned, consumed)
                            onBytes(rawScanned + entriesScanned)
                        }
                    )
                    absorb(scan.matchedIds, matchedPerRule, compiled)
                    rawScanned = maxOf(rawScanned, scan.bytesScanned)
                    if (scan.truncated) truncated = true
                }
            }

            // Decompressed ZIP entries are scanned independently by YARA-X, then their
            // matching IDs join the rule-level condition set just like Kotlin matches.
            for (source in entrySources) {
                if (budget <= 0L) {
                    truncated = true
                    break
                }
                var sourceScanned = 0L
                if (!compiled.matcher.isEmpty) {
                    try {
                        source.open().use { stream ->
                            val scan = compiled.matcher.scan(
                                stream,
                                maxBytesToScan = budget,
                                maxPositionsPerId = 0,
                                onBytesConsumed = { consumed ->
                                    sourceScanned = consumed
                                    onBytes(rawScanned + entriesScanned + sourceScanned)
                                }
                            )
                            absorb(scan.matchedIds, matchedPerRule, compiled)
                            sourceScanned = scan.bytesScanned
                            if (scan.truncated) truncated = true
                            if ((stream as? ApkContentScanner.CappedInputStream)?.capBreached == true) {
                                warnings += "ZIP entry '${source.name}' exceeded the per-entry limit " +
                                    "(${ApkContentScanner.MAX_ENTRY_BYTES / (1024L * 1024L)} MiB); " +
                                    "remaining bytes were not scanned."
                                truncated = true
                            }
                        }
                    } catch (error: Exception) {
                        warnings += "ZIP entry '${source.name}' could not be scanned" +
                            " (${error.message ?: error.javaClass.simpleName})."
                        truncated = true
                    }
                }
                if (nativeScanner != null && budget > 0L && !nativeScanFailed) {
                    try {
                        val limit = minOf(budget, maxBytesToScan, ApkContentScanner.MAX_ENTRY_BYTES)
                        val entry = readEntryForNative(source, limit)
                        if (entry.bytes.isNotEmpty()) {
                            collectNativeMatches(
                                nativeScanner.scanBytes(entry.bytes),
                                compiled,
                                matchedPerRule,
                                nativeConditionMatches
                            )
                        }
                        sourceScanned = maxOf(sourceScanned, entry.bytesRead)
                        if (entry.truncated) {
                            warnings += "ZIP entry '${source.name}' exceeded its scan byte limit; remaining bytes were not scanned."
                            truncated = true
                        }
                    } catch (error: Exception) {
                        warnings += "YARA-X could not scan ZIP entry '${source.name}'" +
                            " (${error.message ?: error.javaClass.simpleName})."
                        truncated = true
                        nativeScanFailed = true
                    } catch (error: LinkageError) {
                        warnings += "YARA-X JNI could not scan ZIP entry '${source.name}'" +
                            " (${error.message ?: error.javaClass.simpleName})."
                        truncated = true
                        nativeScanFailed = true
                    }
                }
                entriesScanned += sourceScanned
                budget = (budget - sourceScanned).coerceAtLeast(0L)
                onBytes(rawScanned + entriesScanned)
            }
        } finally {
            runCatching { nativeScanner?.close() }
        }

        val out = ArrayList<Match>()
        for (ruleIndex in compiled.rules.indices) {
            val rule = compiled.rules[ruleIndex]
            if (nativeScanFailed && (rule.nativeStringSection != null || rule.nativeCondition != null)) continue
            val matched = matchedPerRule[ruleIndex]
            val conditionMatched = if (rule.nativeCondition != null) {
                ruleIndex in nativeConditionMatches
            } else {
                rule.condition.evaluate(matched, rule.stringIdentifiers)
            }
            if (conditionMatched) {
                out += Match(
                    ruleName = rule.name,
                    strings = matched.sorted(),
                    approximate = rule.approximateCondition,
                    description = rule.description
                )
            }
        }
        return Outcome(
            matches = out,
            scannedBytes = rawScanned + entriesScanned,
            truncated = truncated,
            patterns = compiled.patternCount,
            droppedPatterns = compiled.matcher.unusablePatternCount,
            warnings = warnings
        )
    }

    private data class NativeEntry(val bytes: ByteArray, val bytesRead: Long, val truncated: Boolean)

    private fun createNativeScanner(rules: YaraXRules): YaraXScanner {
        val scanner = YaraXScanner(rules)
        try {
            checkNativeStatus(scanner.setTimeout(NATIVE_SCAN_TIMEOUT_SECONDS), "timeout")
            checkNativeStatus(scanner.setMaxMatchesPerPattern(1), "match cap")
            checkNativeStatus(scanner.setMaxScanSize(maxBytesToScan), "scan-size limit")
            checkNativeStatus(scanner.useMmap(true), "memory mapping")
            return scanner
        } catch (error: Exception) {
            runCatching { scanner.close() }
            throw error
        } catch (error: LinkageError) {
            runCatching { scanner.close() }
            throw error
        }
    }

    private fun checkNativeStatus(message: String?, operation: String) {
        if (!message.isNullOrBlank()) throw IOException("YARA-X $operation setup failed: ${message.oneLine()}")
    }

    private fun collectNativeMatches(
        json: String?,
        compiled: Compiled,
        matchedPerRule: Array<HashSet<String>>,
        nativeConditionMatches: MutableSet<Int>
    ) {
        if (json.isNullOrBlank()) throw IOException("YARA-X returned an empty scan result")
        val root = JSONObject(json)
        val nativeError = root.optString("error")
        if (nativeError.isNotBlank()) throw IOException("YARA-X scan error: ${nativeError.oneLine()}")
        val matchingRules = root.optJSONArray("matches")
            ?: throw IOException("YARA-X scan result has no matches array")
        for (ruleIndex in 0 until matchingRules.length()) {
            val nativeRule = matchingRules.optJSONObject(ruleIndex)
                ?: throw IOException("YARA-X scan result contains a malformed rule")
            val nativeIdentifier = nativeRule.optString("identifier")
            val activeRuleIndex = compiled.nativeRuleToRuleIndex[nativeIdentifier]
                ?: throw IOException("YARA-X returned an unexpected rule identifier")
            val rule = compiled.rules[activeRuleIndex]
            if (rule.nativeCondition != null) nativeConditionMatches += activeRuleIndex
            val patterns = nativeRule.optJSONArray("patterns")
                ?: throw IOException("YARA-X matching rule has no pattern results")
            var anyPatternMatched = false
            for (patternIndex in 0 until patterns.length()) {
                val pattern = patterns.optJSONObject(patternIndex)
                    ?: throw IOException("YARA-X scan result contains a malformed pattern")
                val identifier = pattern.optString("identifier").removePrefix("$")
                if (identifier.isBlank() || identifier !in compiled.rules[activeRuleIndex].stringIdentifiers) {
                    throw IOException("YARA-X returned an unexpected string identifier")
                }
                val instances = pattern.optJSONArray("matches")
                    ?: throw IOException("YARA-X pattern result has no matches array")
                if (instances.length() > 0) {
                    matchedPerRule[activeRuleIndex] += identifier
                    anyPatternMatched = true
                }
            }
            if (!anyPatternMatched && rule.nativeCondition == null) {
                throw IOException("YARA-X returned a matching rule without any matched strings")
            }
        }
    }

    private fun readEntryForNative(source: ApkContentScanner.EntrySource, limit: Long): NativeEntry {
        require(limit > 0L && limit <= Int.MAX_VALUE.toLong()) { "Invalid native YARA entry limit: $limit" }
        val output = ByteArrayOutputStream(minOf(limit, 64L * 1024L).toInt())
        val buffer = ByteArray(64 * 1024)
        var copied = 0L
        var truncated = false
        source.open().use { input ->
            while (copied < limit) {
                val requested = minOf(buffer.size.toLong(), limit - copied).toInt()
                val count = input.read(buffer, 0, requested)
                if (count <= 0) break
                output.write(buffer, 0, count)
                copied += count
            }
            if (copied == limit && input.read() >= 0) truncated = true
            if ((input as? ApkContentScanner.CappedInputStream)?.capBreached == true) truncated = true
        }
        return NativeEntry(output.toByteArray(), copied, truncated)
    }

    /** Bir tarama sonucundaki eslesen kalip kimliklerini kural/dizgi kumelerine isler. */
    private fun absorb(
        matchedIds: Set<Any>,
        matchedPerRule: Array<HashSet<String>>,
        compiled: Compiled
    ) {
        for (patternId in matchedIds) {
            val pid = patternId as? Int ?: continue
            val ruleIndex = compiled.patternRule[pid]
            val stringIndex = compiled.patternString[pid]
            matchedPerRule[ruleIndex] += compiled.rules[ruleIndex].strings[stringIndex].identifier
        }
    }
}
