package org.xsecurity.scanner.yara

/**
 * YARA kural dosyasindan okunan sonuc + neyin kaybedildiginin dökümü.
 *
 * Parse edilemeyen bir string/condition bildirimi ilgili kuralın tamamını devre dışı bırakır;
 * sayaçlar ve insan-okur hata listesi UI/rapor katmanına taşınır. Kısmi kural çalıştırılmaz.
 */
class YaraRuleSet(
    val rules: List<YaraRule>,
    /** Hic yuklenemeyen kural sayisi (parser hatasi, bos strings bolumu vb.). */
    val unparsableRules: Int = 0,
    /** Unsupported/malformed declarations counted in rules that were disabled as a whole. */
    val unsupportedStrings: Int = 0,
    /** Legacy telemetry field; the parser now rejects unsupported conditions instead of approximating. */
    val approximateConditions: Int = 0,
    /** Yalnizca `filesize`/`uint16` gibi desteklenmeyen kosullari olan, tamamen atlanan kurallar. */
    val skippedRuleNames: List<String> = emptyList(),
    val problems: List<String> = emptyList(),
    /**
     * P0 false-positive brake: rule IDs dropped by [RuleDenylist] at load time. These are
     * INTENTIONAL skips (not a parse loss) and are also listed in [skippedRuleNames] so the
     * merged engine statistics keep reporting them.
     */
    val deniedRuleNames: List<String> = emptyList()
) {
    val ruleCount: Int get() = rules.size
    val isPartial: Boolean
        get() = unparsableRules > 0 || unsupportedStrings > 0 || approximateConditions > 0 || skippedRuleNames.isNotEmpty()

    companion object {
        val EMPTY = YaraRuleSet(emptyList())
    }
}
