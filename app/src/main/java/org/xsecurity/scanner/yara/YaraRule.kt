package org.xsecurity.scanner.yara

/**
 * Parse edilmis YARA kurali.
 *
 * [approximateCondition] legacy telemetry field. The parser no longer creates approximate
 * rules: an unsupported condition disables the entire rule before it reaches the scanner.
 */
class YaraRule(
    val name: String,
    val strings: List<YaraString>,
    val condition: YaraCondition,
    val approximateCondition: Boolean = false,
    /** Kuralin `meta:` bolumunden alinan `description` varsa. */
    val description: String? = null,
    /** Original strings section for YARA-X when a modifier or condition needs native matching. */
    val nativeStringSection: String? = null,
    /** Exact condition source for expressions evaluated by YARA-X instead of the Kotlin subset. */
    val nativeCondition: String? = null
) {
    val stringIdentifiers: Set<String> = strings.map { it.identifier }.toSet()
}
