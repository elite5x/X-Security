package org.xsecurity.scanner.yara

import org.xsecurity.scanner.core.SignatureDatabaseException
import org.xsecurity.scanner.matcher.HexPatternCodec
import java.io.File

/**
 * YARA kural dosyasi cozumleyici.
 *
 * Onceki surum satir bazli kaba eslesmelerle (`startsWith("rule ")`, `line == "}"`)
 * calisiyordu; bu yuzden
 *  - `private rule` / `global rule` ile baslayan kurallar,
 *  - tek satira yazilmis kurallar,
 *  - hex (`{ ... }`) ve regex (`/ ... /`) string iceren kurallar,
 *  - `\xNN` kacis iceren stringler
 *  ya tamamen kayboluyor ya da bozuk kalip uretiyordu. Artik karakter duzeyinde,
 *  string/regex/yorum ayriminda bir gezginle parse ediliyor; regex/XOR/base64/fullword
 *  bildirimleri ve `uint8`/`uint16`/`uint32` kosullari YARA-X'in native matcher'ina aktariliyor. Cozumlenemeyen her sey
 *  sayacla raporlaniyor (sessiz eleme yok).
 */
class YaraRuleParser(
    private val maxSourceBytes: Long = DEFAULT_MAX_SOURCE_BYTES
) {
    private val nativeIntegerReadPattern = Regex("\\buint(?:8|16|32)\\s*\\(", RegexOption.IGNORE_CASE)

    fun parse(ruleFile: File): YaraRuleSet {
        if (!ruleFile.isFile) {
            throw SignatureDatabaseException("YARA rule file not found: ${ruleFile.absolutePath}")
        }
        val size = ruleFile.length()
        if (size > maxSourceBytes) {
            throw SignatureDatabaseException(
                "YARA rule file exceeds the size limit: $size > $maxSourceBytes bytes (${ruleFile.name})"
            )
        }
        val source = try {
            ruleFile.readText(Charsets.UTF_8)
        } catch (error: Exception) {
            throw SignatureDatabaseException("YARA rule file could not be read: ${ruleFile.absolutePath}", error)
        }
        val set = parseSource(source)
        if (set.rules.isEmpty()) {
            throw SignatureDatabaseException(
                "YARA file contains no scannable rules (${ruleFile.name}, $size bytes; " +
                    "unparsable rules=${set.unparsableRules}, unsupported strings=${set.unsupportedStrings})" +
                    problemSuffix(set)
            )
        }
        return set
    }

    fun parseSource(source: String): YaraRuleSet {
        val text = stripComments(source)
        val rules = ArrayList<YaraRule>()
        val problems = ArrayList<String>()
        val skipped = ArrayList<String>()
        val denied = ArrayList<String>()
        var unparsable = 0
        var unsupportedStrings = 0
        var approximate = 0

        val cursor = Cursor(text)
        var depth = 0
        while (!cursor.atEnd) {
            val ch = cursor.peek()
            when {
                ch == '"' -> cursor.skipQuoted()
                ch == '{' -> {
                    depth++
                    cursor.advance()
                }
                ch == '}' -> {
                    if (depth > 0) depth--
                    cursor.advance()
                }
                depth == 0 && Cursor.isIdentStart(ch) -> {
                    val word = cursor.readWord()
                    if (word == "rule") {
                        when (val outcome = parseRule(cursor)) {
                            is RuleOutcome.Ok -> {
                                if (RuleDenylist.isDenied(outcome.rule.name)) {
                                    // P0 false-positive brake: the rule is dropped at LOAD time
                                    // (whatever file it came from) and reported, never silently.
                                    denied += outcome.rule.name
                                    skipped += outcome.rule.name
                                    if (problems.size < MAX_PROBLEMS) {
                                        problems += RuleDenylist.problem(outcome.rule.name)
                                    }
                                } else {
                                    rules += outcome.rule
                                    unsupportedStrings += outcome.unsupportedStrings
                                    if (outcome.rule.approximateCondition) approximate++
                                }
                            }
                            is RuleOutcome.Failed -> {
                                unparsable++
                                unsupportedStrings += outcome.unsupportedStrings
                                outcome.ruleName?.let { skipped += it }
                                if (problems.size < MAX_PROBLEMS && outcome.reason != null) {
                                    problems += "${outcome.ruleName ?: "(isimsiz kural)"}: ${outcome.reason}"
                                }
                            }
                        }
                        depth = 0
                    } else if (word == "import" || word == "include") {
                        cursor.skipToLineEnd()
                    }
                    // private / global / abstract modifier'lari yok sayilir; sonraki
                    // yineleme "rule" kelimesini yakalar.
                }
                else -> cursor.advance()
            }
        }

        return YaraRuleSet(rules, unparsable, unsupportedStrings, approximate, skipped, problems, denied)
    }

    // --- Kural govdesi ------------------------------------------------------

    private sealed class RuleOutcome {
        class Ok(val rule: YaraRule, val unsupportedStrings: Int) : RuleOutcome()
        class Failed(
            val ruleName: String?,
            val reason: String?,
            val unsupportedStrings: Int = 0
        ) : RuleOutcome()
    }

    private fun parseRule(c: Cursor): RuleOutcome {
        c.skipWhitespace()
        val name = c.readWord()
        if (name.isEmpty()) return RuleOutcome.Failed(null, "'rule' kelimesinden sonra kimlik okunamadi")

        c.skipWhitespace()
        if (c.peek() == ':') {
            // Etiketler: `rule Foo : tag1 tag2 {`
            c.advance()
            while (!c.atEnd && c.peek() != '{') c.advance()
        }
        c.skipWhitespace()
        if (c.peek() != '{') return RuleOutcome.Failed(name, "kural govdesi '{' ile baslamiyor")
        c.advance()
        val body = c.readBracedBody()
            ?: return RuleOutcome.Failed(name, "kural govdesi kapanis kiraji bulunamiyor")

        var stringsSection: String? = null
        var conditionSection: String? = null
        var description: String? = null
        for (section in splitSections(body)) {
            when (section.first) {
                "strings" -> stringsSection = section.second
                "condition" -> conditionSection = section.second
                "meta" -> description = findMetaString(section.second, "description") ?: description
            }
        }

        val stringsOutcome = stringsSection?.let { parseStringsSection(it) }
            ?: StringsOutcome(emptyList(), 0)
        if (stringsSection == null) {
            return RuleOutcome.Failed(name, "strings: section is missing")
        }
        if (stringsOutcome.unsupported > 0) {
            // A partially parsed rule can change YARA semantics. Reject the whole rule rather
            // than scanning a weaker subset of its declared strings.
            return RuleOutcome.Failed(
                name,
                "strings: ${stringsOutcome.unsupported} unsupported or malformed declaration(s); rule disabled" +
                    stringsOutcome.problems.take(3).takeIf { it.isNotEmpty() }
                        ?.joinToString(prefix = " (", postfix = ")", separator = "; ").orEmpty(),
                stringsOutcome.unsupported
            )
        }
        if (stringsOutcome.strings.isEmpty()) {
            return RuleOutcome.Failed(name, "strings: no supported string declarations")
        }
        val duplicateIdentifiers = stringsOutcome.strings.groupingBy { it.identifier }
            .eachCount().filterValues { it > 1 }.keys
        if (duplicateIdentifiers.isNotEmpty()) {
            return RuleOutcome.Failed(
                name,
                "strings: duplicate identifier(s): ${duplicateIdentifiers.take(3).joinToString(", ")}"
            )
        }

        val condition = parseCondition(conditionSection ?: "")
        val parsedCondition = condition.condition
            ?: return RuleOutcome.Failed(
                name,
                "condition: ${condition.error ?: "unsupported syntax"}; rule disabled"
            )
        val declaredIdentifiers = stringsOutcome.strings.map { it.identifier }.toSet()
        if (condition.nativeCondition == null) {
            val unknownIdentifiers = undefinedConditionIdentifiers(parsedCondition, declaredIdentifiers)
            if (unknownIdentifiers.isNotEmpty()) {
                return RuleOutcome.Failed(
                    name,
                    "condition: references undefined string identifier(s): ${unknownIdentifiers.take(3).joinToString(", ")}"
                )
            }
        }
        val rule = YaraRule(
            name = name,
            strings = stringsOutcome.strings,
            condition = parsedCondition,
            approximateCondition = false,
            description = description,
            nativeStringSection = stringsOutcome.nativeStringSection
                ?: stringsSection.takeIf { condition.nativeCondition != null },
            nativeCondition = condition.nativeCondition
        )
        return RuleOutcome.Ok(rule, stringsOutcome.unsupported)
    }

    // --- strings: bolumu ---------------------------------------------------

    internal class StringsOutcome(
        val strings: List<YaraString>,
        val unsupported: Int,
        val nativeStringSection: String? = null,
        val problems: List<String> = emptyList()
    )

    internal fun parseStringsSection(section: String): StringsOutcome {
        val c = Cursor(section)
        val out = ArrayList<YaraString>()
        val problems = ArrayList<String>()
        var unsupported = 0
        var requiresNative = false

        while (!c.atEnd) {
            c.skipWhitespace()
            if (c.atEnd) break
            val ch = c.peek()
            if (ch == '}') {
                c.advance()
                continue
            }
            if (ch != '$') {
                if (Cursor.isIdentStart(ch)) c.readWord() else c.advance()
                continue
            }
            c.advance()
            val identifier = c.readWord()
            if (identifier.isEmpty()) {
                unsupported++
                problems += "missing string identifier"
                c.skipToLineEnd()
                continue
            }
            c.skipWhitespace()
            val afterName = c.peek()
            if (afterName == '[' || afterName == '*') {
                // string dizileri: `$a[1] = "x"` / `$a* = { 41 }`
                unsupported++
                problems += "string arrays are unsupported"
                c.skipToLineEnd()
                continue
            }
            if (afterName != '=') {
                unsupported++
                problems += "malformed string declaration"
                c.skipToLineEnd()
                continue
            }
            c.advance()
            c.skipWhitespace()

            when (c.peek()) {
                '"' -> {
                    val bytes = c.readQuotedBytes()
                    if (bytes == null) {
                        unsupported++
                        problems += "malformed text string"
                        c.skipToLineEnd()
                        continue
                    }
                    val mods = c.readModifiers()
                    if (mods.unsupportedName != null) {
                        unsupported++
                        problems += mods.unsupportedName
                        continue
                    }
                    requiresNative = requiresNative || mods.requiresNative
                    out += YaraString(
                        identifier = identifier,
                        bytes = bytes,
                        mask = null,
                        isText = true,
                        ascii = mods.ascii,
                        wide = mods.wide,
                        nocase = mods.nocase
                    )
                }
                '{' -> {
                    c.advance()
                    val hex = c.readUntilMatchingBrace()
                    if (hex == null) {
                        unsupported++
                        problems += "malformed hex string (missing closing brace)"
                        continue
                    }
                    if (HexPatternCodec.looksUnsupported(hex)) {
                        unsupported++
                        problems += "unsupported hex string syntax"
                        continue
                    }
                    val decoded = HexPatternCodec.decode(hex)
                    if (decoded == null) {
                        unsupported++
                        problems += "malformed hex string"
                        continue
                    }
                    val mods = c.readModifiers()
                    if (mods.unsupportedName != null) {
                        unsupported++
                        problems += mods.unsupportedName
                        continue
                    }
                    requiresNative = requiresNative || mods.requiresNative
                    out += YaraString(
                        identifier = identifier,
                        bytes = decoded.bytes,
                        mask = decoded.mask,
                        isText = false
                    )
                }
                '/' -> {
                    if (!c.skipRegexLiteral()) {
                        unsupported++
                        problems += "malformed regex string (missing closing delimiter)"
                        continue
                    }
                    val mods = c.readModifiers()
                    if (mods.unsupportedName != null) {
                        unsupported++
                        problems += mods.unsupportedName
                        continue
                    }
                    // Regex declarations and their modifiers are preserved verbatim and
                    // compiled/scanned by YARA-X; the Kotlin matcher cannot approximate them.
                    requiresNative = true
                    out += YaraString(identifier = identifier, bytes = byteArrayOf(), isText = true)
                }
                else -> {
                    unsupported++
                    c.skipToLineEnd()
                }
            }
        }
        return StringsOutcome(
            strings = out,
            unsupported = unsupported,
            nativeStringSection = section.takeIf { requiresNative },
            problems = problems
        )
    }

    // --- condition: bolumu -------------------------------------------------

    internal class ConditionOutcome(
        val condition: YaraCondition?,
        val error: String?,
        val nativeCondition: String? = null
    )

    internal fun parseCondition(section: String): ConditionOutcome {
        if (nativeIntegerReadPattern.containsMatchIn(section)) {
            // Keep the complete source expression. In particular, do not discard the other
            // half of `uint16(0) == ... and $a` or try to emulate it with a string-only AST.
            return ConditionOutcome(YaraCondition.NativeOnly, null, section.trim())
        }

        val tokens = tokenize(section)
        if (tokens.isEmpty()) return unsupportedCondition(tokens)

        val ofIndex = tokens.indexOfFirst { it.equals("of", ignoreCase = true) }
        if (ofIndex > 0) {
            // `of` constructs are accepted only as the complete condition. Never discard
            // a prefix such as `uint16(0) == ... and` and reinterpret the remaining suffix.
            if (ofIndex != 1) return unsupportedCondition(tokens)
            val quantifier = tokens[ofIndex - 1]
            val tail = tokens.subList(ofIndex + 1, tokens.size)
            val isThem = tail.size == 1 && tail[0].equals("them", ignoreCase = true)
            if (isThem) {
                val condition = when {
                    quantifier.equals("any", ignoreCase = true) -> YaraCondition.AnyOfThem
                    quantifier.equals("all", ignoreCase = true) -> YaraCondition.AllOfThem
                    quantifier.equals("none", ignoreCase = true) -> YaraCondition.NoneOfThem
                    else -> quantifier.toIntOrNull()?.takeIf { it >= 0 }?.let { YaraCondition.CountOfThem(it) }
                }
                if (condition != null) return ConditionOutcome(condition, null)
            }
            if (tail.size >= 3 && tail[0] == "(" && tail[tail.size - 1] == ")") {
                val selectors = tail.subList(1, tail.size - 1).filter { it != "," }
                if (selectors.isNotEmpty() && selectors.all { isSelectorToken(it) }) {
                    // Preserve the `$`-stripped prefix selector (`a*`) for the matcher.
                    val cleaned = selectors.map { it.removePrefix("$") }
                    val mode = when {
                        quantifier.equals("any", ignoreCase = true) -> YaraCondition.OfThem.Mode.ANY
                        quantifier.equals("all", ignoreCase = true) -> YaraCondition.OfThem.Mode.ALL
                        quantifier.equals("none", ignoreCase = true) -> YaraCondition.OfThem.Mode.NONE
                        else -> null
                    }
                    if (mode != null) {
                        return ConditionOutcome(YaraCondition.OfThem(mode, 0, cleaned), null)
                    }
                    val count = quantifier.toIntOrNull()?.takeIf { it >= 0 }
                    if (count != null) {
                        return ConditionOutcome(
                            YaraCondition.OfThem(YaraCondition.OfThem.Mode.COUNT, count, cleaned),
                            null
                        )
                    }
                }
            }
            return unsupportedCondition(tokens)
        }

        // Supported boolean subset: `$a and $b`, `$a or $b`, `not $a`.
        val terms = ArrayList<Term>()
        var operator: String? = null
        var index = 0
        var valid = true
        while (index < tokens.size) {
            var negated = false
            if (tokens[index].equals("not", ignoreCase = true)) {
                negated = true
                index++
            }
            if (index >= tokens.size) {
                valid = false
                break
            }
            val token = tokens[index]
            if (!isSelectorToken(token) || token.endsWith("*")) {
                valid = false
                break
            }
            terms += Term(stripDollar(token), negated)
            index++
            if (index < tokens.size) {
                val op = tokens[index]
                val normalised = when {
                    op.equals("and", ignoreCase = true) -> "and"
                    op.equals("or", ignoreCase = true) -> "or"
                    else -> null
                }
                if (normalised == null) {
                    valid = false
                    break
                }
                if (operator == null) {
                    operator = normalised
                } else if (operator != normalised) {
                    valid = false
                    break
                }
                index++
                if (index >= tokens.size) {
                    valid = false
                    break
                }
            }
        }
        if (!valid || terms.isEmpty()) return unsupportedCondition(tokens)
        val condition = if (operator == "and") YaraCondition.AndTerms(terms) else YaraCondition.OrTerms(terms)
        return ConditionOutcome(condition, null)
    }

    private fun undefinedConditionIdentifiers(
        condition: YaraCondition,
        declaredIdentifiers: Set<String>
    ): Set<String> = when (condition) {
        YaraCondition.AnyOfThem,
        YaraCondition.AllOfThem,
        YaraCondition.NoneOfThem,
        YaraCondition.NativeOnly,
        YaraCondition.Never,
        is YaraCondition.CountOfThem -> emptySet()
        is YaraCondition.OfThem -> condition.selectors.filter { selector ->
            if (selector.endsWith('*')) {
                declaredIdentifiers.none { it.startsWith(selector.dropLast(1)) }
            } else {
                selector !in declaredIdentifiers
            }
        }.toSet()
        is YaraCondition.AndTerms -> condition.terms.map { it.identifier }.filter { it !in declaredIdentifiers }.toSet()
        is YaraCondition.OrTerms -> condition.terms.map { it.identifier }.filter { it !in declaredIdentifiers }.toSet()
    }

    /** Unsupported conditions are rejected so no rule can silently change meaning. */
    private fun unsupportedCondition(tokens: List<String>): ConditionOutcome {
        val summary = tokens.take(12).joinToString(" ").take(120)
        return ConditionOutcome(null, if (summary.isBlank()) "empty condition" else "unsupported syntax: $summary")
    }

    private fun isSelectorToken(token: String): Boolean {
        if (!token.startsWith("$") || token.length < 2) return false
        val body = if (token.endsWith("*")) token.substring(1, token.length - 1) else token.substring(1)
        if (body.isEmpty()) return false
        return body.all { it.isLetterOrDigit() || it == '_' }
    }

    private fun stripDollar(token: String): String = token.removePrefix("$").removeSuffix("*")

    private fun tokenize(text: String): List<String> {
        val out = ArrayList<String>()
        val sb = StringBuilder()
        for (ch in text) {
            if (ch == '$' || ch == '(' || ch == ')' || ch == ',' || ch == ';' || ch.isWhitespace()) {
                if (sb.isNotEmpty()) {
                    out += sb.toString()
                    sb.setLength(0)
                }
                when (ch) {
                    '$' -> sb.append('$')
                    '(', ')', ',' -> out += ch.toString()
                }
            } else {
                sb.append(ch)
            }
        }
        if (sb.isNotEmpty()) out += sb.toString()
        return out
    }

    // --- Meta -------------------------------------------------------------

    private fun findMetaString(section: String, key: String): String? {
        for (rawLine in section.lineSequence()) {
            val line = rawLine.trim()
            if (!line.startsWith(key, ignoreCase = true)) continue
            val afterKey = line.substring(key.length).trimStart()
            if (!afterKey.startsWith("=")) continue
            val value = afterKey.substring(1).trim()
            if (!value.startsWith("\"")) continue
            val bytes = Cursor.readQuoted(value, 0)?.first ?: continue
            return String(bytes, Charsets.UTF_8)
        }
        return null
    }

    // --- Gezgin -------------------------------------------------------------

    internal class Cursor(val text: String) {
        var i: Int = 0

        val atEnd: Boolean get() = i >= text.length
        fun peek(): Char = if (atEnd) ' ' else text[i]
        fun advance() {
            i++
        }

        fun skipWhitespace() {
            while (!atEnd && text[i].isWhitespace()) i++
        }

        fun skipToLineEnd() {
            while (!atEnd && text[i] != '\n') i++
        }

        fun readWord(): String {
            val start = i
            while (!atEnd && isIdentPart(text[i])) i++
            return text.substring(start, i)
        }

        fun skipQuoted() {
            i = skipQuotedIn(text, i)
        }

        /** '"' ile başlayan literalin baytlarini okur ve indeksi kapatandan sonrasina alir. */
        fun readQuotedBytes(): ByteArray? {
            if (peek() != '"') return null
            val result = readQuoted(text, i) ?: return null
            i = result.second
            return result.first
        }

        /**
         * '{' tuketilmis varsayimiyla esleşen '}'-a kadar govdeyi okur ve kiraci tuketir.
         * Tırnakli stringleri atlar, ic ice parantezleri sayar.
         */
        fun readBracedBody(): String? {
            val start = i
            var depth = 1
            while (!atEnd) {
                val ch = text[i]
                when {
                    ch == '"' -> i = skipQuotedIn(text, i)
                    ch == '{' -> {
                        depth++
                        i++
                    }
                    ch == '}' -> {
                        depth--
                        if (depth == 0) {
                            val body = text.substring(start, i)
                            i++
                            return body
                        }
                        i++
                    }
                    else -> i++
                }
            }
            return null
        }

        fun readUntilMatchingBrace(): String? {
            val start = i
            while (!atEnd) {
                if (text[i] == '}') {
                    val value = text.substring(start, i)
                    i++
                    return value
                }
                i++
            }
            return null
        }

        internal class Mods(
            val ascii: Boolean,
            val wide: Boolean,
            val nocase: Boolean,
            val requiresNative: Boolean,
            val unsupportedName: String?
        )

        /** Parse common modifiers; YARA-X owns semantics we do not emulate (regex/xor/base64/fullword). */
        fun readModifiers(): Mods {
            var ascii = false
            var wide = false
            var nocase = false
            var requiresNative = false
            var unsupported: String? = null
            while (true) {
                val mark = i
                skipWhitespace()
                if (atEnd || !isIdentStart(peek())) {
                    i = mark
                    break
                }
                val word = readWord()
                when (word.lowercase()) {
                    "ascii" -> ascii = true
                    "wide" -> wide = true
                    "nocase" -> nocase = true
                    "fullword" -> requiresNative = true
                    "xor", "base64", "base64wide" -> {
                        requiresNative = true
                        skipWhitespace()
                        if (peek() == '(' && !skipModifierArguments()) {
                            unsupported = "malformed ${word.lowercase()} modifier"
                            break
                        }
                    }
                    else -> {
                        unsupported = "unsupported modifier '${word.lowercase()}'"
                        i = mark
                        break
                    }
                }
            }
            // YARA: ascii/wide not specified means ASCII by default.
            val effectiveAscii = ascii || !wide
            return Mods(
                ascii = effectiveAscii,
                wide = wide,
                nocase = nocase,
                requiresNative = requiresNative,
                unsupportedName = unsupported
            )
        }

        /** Consume an optional balanced modifier argument, including quoted alphabets. */
        private fun skipModifierArguments(): Boolean {
            if (peek() != '(') return true
            var depth = 0
            var inQuote = false
            var escaped = false
            while (!atEnd) {
                val ch = text[i++]
                if (inQuote) {
                    if (escaped) escaped = false
                    else when (ch) {
                        '\\' -> escaped = true
                        '"' -> inQuote = false
                    }
                    continue
                }
                when (ch) {
                    '"' -> inQuote = true
                    '(' -> depth++
                    ')' -> {
                        depth--
                        if (depth == 0) return true
                        if (depth < 0) return false
                    }
                }
            }
            return false
        }

        fun skipRegexLiteral(): Boolean {
            if (peek() != '/') return false
            advance()
            var escaped = false
            var inClass = false
            while (!atEnd) {
                val ch = text[i]
                i++
                if (escaped) {
                    escaped = false
                    continue
                }
                when {
                    ch == '\\' -> escaped = true
                    inClass && ch == ']' -> inClass = false
                    ch == '[' -> inClass = true
                    !inClass && ch == '/' -> return true
                }
            }
            return false
        }

        companion object {
            fun isIdentPart(c: Char): Boolean = c.isLetterOrDigit() || c == '_'
            fun isIdentStart(c: Char): Boolean = c.isLetter() || c == '_'

            fun skipQuotedIn(s: String, from: Int): Int {
                if (from >= s.length || s[from] != '"') return from + 1
                var j = from + 1
                var escaped = false
                while (j < s.length) {
                    val ch = s[j]
                    if (escaped) {
                        escaped = false
                        j++
                        continue
                    }
                    when (ch) {
                        '\\' -> {
                            escaped = true
                            j++
                        }
                        '"' -> return j + 1
                        '\n' -> return j
                        else -> j++
                    }
                }
                return j
            }

            /** from: '"' indeksi. Kapanis kaclirsa veya kacis bozuksa null. */
            fun readQuoted(s: String, from: Int): Pair<ByteArray, Int>? {
                if (from >= s.length || s[from] != '"') return null
                val out = ArrayList<Int>()
                var j = from + 1
                while (j < s.length) {
                    val ch = s[j]
                    if (ch == '"') {
                        return ByteArray(out.size) { index -> out[index].toByte() } to (j + 1)
                    }
                    if (ch == '\n') return null
                    if (ch != '\\') {
                        appendChar(out, ch)
                        j++
                        continue
                    }
                    if (j + 1 >= s.length) return null
                    val e = s[j + 1]
                    j += 2
                    when (e) {
                        'n' -> out += '\n'.code
                        't' -> out += '\t'.code
                        'r' -> out += '\r'.code
                        'f' -> out += 12
                        'v' -> out += 11
                        'a' -> out += 7
                        'b' -> out += 8
                        '"' -> out += '"'.code
                        '\'' -> out += '\''.code
                        '\\' -> out += '\\'.code
                        'x' -> {
                            if (j + 1 >= s.length) return null
                            val hi = hexDigit(s[j])
                            val lo = hexDigit(s[j + 1])
                            if (hi < 0 || lo < 0) return null
                            out += (hi shl 4) or lo
                            j += 2
                        }
                        // YARA'da gecersiz bir kacis; tolerans gosterip literal aliyoruz.
                        else -> appendChar(out, e)
                    }
                }
                return null
            }

            private fun appendChar(out: MutableList<Int>, ch: Char) {
                if (ch.code < 0x80) {
                    out += ch.code
                } else {
                    for (b in ch.toString().encodeToByteArray()) out += b.toInt() and 0xFF
                }
            }

            private fun hexDigit(c: Char): Int = when (c) {
                in '0'..'9' -> c - '0'
                in 'a'..'f' -> c - 'a' + 10
                in 'A'..'F' -> c - 'A' + 10
                else -> -1
            }
        }
    }

    // --- Metin duzeyi yardimcilar -----------------------------------------

    /** Yorumlari kaldirir; tırnaklı stringlere dokunmaz. */
    internal fun stripComments(source: String): String {
        if (!source.contains("//") && !source.contains("/*")) return source
        val out = StringBuilder(source.length)
        var i = 0
        while (i < source.length) {
            val ch = source[i]
            when {
                ch == '"' -> {
                    val end = Cursor.skipQuotedIn(source, i)
                    out.append(source, i, end.coerceAtMost(source.length))
                    i = end
                }
                ch == '/' && isRegexContext(source, i) -> {
                    val end = skipRegex(source, i)
                    out.append(source, i, end)
                    i = end
                }
                ch == '/' && i + 1 < source.length && source[i + 1] == '/' -> {
                    while (i < source.length && source[i] != '\n') i++
                    out.append('\n')
                }
                ch == '/' && i + 1 < source.length && source[i + 1] == '*' -> {
                    var j = i + 2
                    while (j + 1 < source.length && !(source[j] == '*' && source[j + 1] == '/')) j++
                    i = (j + 2).coerceAtMost(source.length)
                    out.append(' ')
                }
                else -> {
                    out.append(ch)
                    i++
                }
            }
        }
        return out.toString()
    }

    /** Govdeyi `label: icerik` parcalarina ayirir; string/regex icine girmez. */
    internal fun splitSections(body: String): List<Pair<String, String>> {
        val result = ArrayList<Pair<String, String>>()
        var i = 0
        var depth = 0
        var label: String? = null
        var sectionStart = 0
        val n = body.length
        while (i < n) {
            val ch = body[i]
            when {
                ch == '"' -> i = Cursor.skipQuotedIn(body, i)
                ch == '{' -> {
                    depth++
                    i++
                }
                ch == '}' -> {
                    if (depth > 0) depth--
                    i++
                }
                ch == '/' && isRegexContext(body, i) -> i = skipRegex(body, i)
                depth == 0 && Cursor.isIdentStart(ch) -> {
                    val start = i
                    var j = i
                    while (j < n && Cursor.isIdentPart(body[j])) j++
                    if (j < n && body[j] == ':' && (j + 1 >= n || body[j + 1] != ':')) {
                        if (label != null) {
                            result += label to body.substring(sectionStart, start).trim()
                        }
                        label = body.substring(start, j).lowercase()
                        sectionStart = j + 1
                        i = j + 1
                    } else {
                        i = j
                    }
                }
                else -> i++
            }
        }
        if (label != null) result += label to body.substring(sectionStart, n).trim()
        return result
    }

    /** '/' karakterinden once `=`/`(`/`,` gibi bir regex baglami var mi? */
    private fun isRegexContext(body: String, index: Int): Boolean {
        var j = index - 1
        while (j >= 0 && body[j].isWhitespace()) j--
        if (j < 0) return false
        return when (body[j]) {
            '=', '(', ',', '|', '&', '!', '?', ':' -> true
            else -> false
        }
    }

    private fun skipRegex(body: String, from: Int): Int {
        var j = from + 1
        var escaped = false
        var inCharacterClass = false
        while (j < body.length) {
            val ch = body[j]
            if (escaped) {
                escaped = false
                j++
                continue
            }
            when {
                ch == '\\' -> {
                    escaped = true
                    j++
                }
                inCharacterClass && ch == ']' -> {
                    inCharacterClass = false
                    j++
                }
                ch == '[' -> {
                    inCharacterClass = true
                    j++
                }
                !inCharacterClass && ch == '/' -> return j + 1
                else -> j++
            }
        }
        return body.length
    }

    private fun problemSuffix(set: YaraRuleSet): String =
        if (set.problems.isEmpty()) "" else " | examples: ${set.problems.joinToString(" / ")}"

    companion object {
        const val DEFAULT_MAX_SOURCE_BYTES: Long = 8L * 1024L * 1024L
        private const val MAX_PROBLEMS = 20
    }
}
