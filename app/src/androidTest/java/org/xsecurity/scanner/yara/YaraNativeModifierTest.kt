package org.xsecurity.scanner.yara

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.xsecurity.scanner.engine.ApkContentScanner

/** Device-side checks exercise the pinned YARA-X JNI engine, not the Kotlin parser approximation. */
@RunWith(AndroidJUnit4::class)
class YaraNativeModifierTest {

    private val parser = YaraRuleParser()
    private val scanner = YaraScanner()

    @Test
    fun bundledRulesCompileFullyWithTheNativeMatcher() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val source = context.assets.open("signatures/rules.yar").bufferedReader().use { it.readText() }
        val parsed = parser.parseSource(source)
        assertEquals(0, parsed.unparsableRules)
        assertEquals(0, parsed.unsupportedStrings)

        val compiled = scanner.compile(parsed.rules)
        try {
            assertTrue("all bundled rules must survive native compilation", compiled.nativeCompileProblems.isEmpty())
            assertEquals(parsed.rules.size, compiled.rules.size)
        } finally {
            compiled.close()
        }
    }

    @Test
    fun regexModifierMatchesRegexExpression() {
        assertRuleMatch(
            rule = """
                rule RegexModifier {
                    strings:
                        ${'$'}re = /payload-[0-9]{2,4}/ ascii
                    condition:
                        ${'$'}re
                }
            """.trimIndent(),
            content = "prefix payload-731 suffix".toByteArray(),
            expected = true
        )
    }

    @Test
    fun advancedMatchesFeedOriginalConditionEvaluation() {
        val rule = """
            rule NativeCondition {
                strings:
                    ${'$'}re = /payload-[0-9]{2,4}/
                    ${'$'}plain = "required-token"
                condition:
                    ${'$'}re and ${'$'}plain
            }
        """.trimIndent()
        assertRuleMatch(rule, "payload-731 required-token".toByteArray(), expected = true)
        assertRuleMatch(rule, "payload-731 only".toByteArray(), expected = false)
    }

    @Test
    fun uintIntegerHelpersAreEvaluatedByTheFullNativeCondition() {
        val rule = """
            rule IntegerHeader {
                strings:
                    ${'$'}marker = "native-integer-header"
                condition:
                    uint8(0) == 0x41 and uint16(1) == 0x0302 and
                    uint32(3) == 0x07060504 and ${'$'}marker
            }
        """.trimIndent()
        val prefix = byteArrayOf(0x41, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07)
        val matching = prefix + "native-integer-header".toByteArray()
        val nonmatching = prefix.copyOf().also { it[0] = 0x42 } + "native-integer-header".toByteArray()

        assertRuleMatch(rule, matching, expected = true)
        assertRuleMatch(rule, nonmatching, expected = false)
    }

    @Test
    fun integerReadConditionCanMatchWithoutAnyStringMatch() {
        val rule = """
            rule IntegerOnly {
                strings:
                    ${'$'}unused = "not-present"
                condition:
                    uint16(0) == 0x0201
            }
        """.trimIndent()
        assertRuleMatch(rule, byteArrayOf(0x01, 0x02), expected = true)
        assertRuleMatch(rule, byteArrayOf(0x02, 0x01), expected = false)
    }

    @Test
    fun nativeNegativeConditionEvaluatesWhenNoStringMatches() {
        val rule = """
            rule NativeNegative {
                strings:
                    ${'$'}re = /forbidden-token-[0-9]+/
                condition:
                    not ${'$'}re
            }
        """.trimIndent()
        assertRuleMatch(rule, "ordinary content".toByteArray(), expected = true)
        assertRuleMatch(rule, "forbidden-token-42".toByteArray(), expected = false)
    }

    @Test
    fun xorModifierMatchesXoredBytes() {
        val data = "secret".encodeToByteArray().map { (it.toInt() xor 0x42).toByte() }.toByteArray()
        assertRuleMatch(
            rule = """
                rule XorModifier {
                    strings:
                        ${'$'}xor = "secret" xor(0x42)
                    condition:
                        ${'$'}xor
                }
            """.trimIndent(),
            content = data,
            expected = true
        )
    }

    @Test
    fun base64ModifierMatchesEncodedContent() {
        assertRuleMatch(
            rule = """
                rule Base64Modifier {
                    strings:
                        ${'$'}b64 = "payload" base64
                    condition:
                        ${'$'}b64
                }
            """.trimIndent(),
            content = "cGF5bG9hZA==".toByteArray(),
            expected = true
        )
    }

    @Test
    fun base64wideModifierMatchesWideEncodedContent() {
        // YARA-X's documented base64wide representation of base64("foobar").
        val encoded = byteArrayOf(
            'Z'.code.toByte(), 0,
            'm'.code.toByte(), 0,
            '9'.code.toByte(), 0,
            'v'.code.toByte(), 0,
            'Y'.code.toByte(), 0,
            'm'.code.toByte(), 0,
            'F'.code.toByte(), 0,
            'y'.code.toByte(), 0
        )
        assertRuleMatch(
            rule = """
                rule Base64WideModifier {
                    strings:
                        ${'$'}b64 = "foobar" base64wide
                    condition:
                        ${'$'}b64
                }
            """.trimIndent(),
            content = encoded,
            expected = true
        )
    }

    @Test
    fun fullwordModifierRejectsEmbeddedWord() {
        val rule = """
            rule FullwordModifier {
                strings:
                    ${'$'}word = "agent" fullword
                condition:
                    ${'$'}word
            }
        """.trimIndent()
        assertRuleMatch(rule, "x agent y".toByteArray(), expected = true)
        assertRuleMatch(rule, "xagentx".toByteArray(), expected = false)
    }

    @Test
    fun nativeScanHonorsTheConfiguredByteCeilingAndReportsTruncation() {
        val parsed = parser.parseSource(
            "rule NativeTail { strings: ${'$'}tail = /TAIL-MARKER/ condition: ${'$'}tail }"
        )
        val file = File.createTempFile(
            "xsec-yara-native-limit-",
            ".bin",
            InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        )
        try {
            file.writeBytes(ByteArray(256) { 'x'.code.toByte() } + "TAIL-MARKER".toByteArray())
            val outcome = YaraScanner(maxBytesToScan = 64L).match(file, parsed.rules)
            assertTrue("native scan must report its byte cap", outcome.truncated)
            assertTrue("data beyond the configured cap must not match", outcome.matches.isEmpty())
        } finally {
            file.delete()
        }
    }

    @Test
    fun malformedNativeRegexDisablesTheRuleAtCompileTime() {
        val parsed = parser.parseSource(
            """
            rule InvalidRegex {
                strings:
                    ${'$'}re = /(/
                condition:
                    ${'$'}re
            }
            """.trimIndent()
        )
        assertEquals(1, parsed.rules.size)
        val compiled = scanner.compile(parsed.rules)
        try {
            assertTrue("a native compile error must not leave a scannable rule", compiled.rules.isEmpty())
            assertEquals(1, compiled.nativeCompileProblems.size)
        } finally {
            compiled.close()
        }
    }

    @Test
    fun nativeCompileFailureDisablesOnlyItsRule() {
        val parsed = parser.parseSource(
            """
            rule InvalidRegex {
                strings:
                    ${'$'}bad = /(/
                condition:
                    ${'$'}bad
            }
            rule ValidRegex {
                strings:
                    ${'$'}good = /native-valid-[0-9]{3}/
                condition:
                    ${'$'}good
            }
            """.trimIndent()
        )
        assertEquals(2, parsed.rules.size)
        val compiled = scanner.compile(parsed.rules)
        val file = File.createTempFile(
            "xsec-yara-native-compile-",
            ".bin",
            InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        )
        try {
            assertEquals(listOf("ValidRegex"), compiled.rules.map { it.name })
            assertEquals(listOf("InvalidRegex"), compiled.nativeCompileProblems.map { it.ruleName })
            file.writeBytes("native-valid-731".toByteArray())
            val outcome = scanner.matchBundle(compiled, file, emptyList(), 0L)
            assertFalse("valid native rule must scan completely", outcome.truncated)
            assertTrue(outcome.matches.any { it.ruleName == "ValidRegex" })
        } finally {
            compiled.close()
            file.delete()
        }
    }

    @Test
    fun advancedRegexScansDecompressedZipEntriesNotOnlyRawArchiveBytes() {
        val rule = """
            rule CompressedEntry {
                strings:
                    ${'$'}entry = /inside-decompressed-entry-[0-9]{4}/
                condition:
                    ${'$'}entry
            }
        """.trimIndent()
        val parsed = parser.parseSource(rule)
        assertEquals(1, parsed.rules.size)
        val file = File.createTempFile(
            "xsec-yara-native-zip-",
            ".apk",
            InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        )
        val compiled = scanner.compile(parsed.rules)
        try {
            ZipOutputStream(file.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("classes.dex"))
                zip.write("prefix inside-decompressed-entry-7319 suffix".toByteArray())
                zip.closeEntry()
            }

            val rawOnly = scanner.matchBundle(compiled, file, emptyList(), 0L)
            assertTrue("compressed payload should not be found in raw ZIP bytes", rawOnly.matches.isEmpty())

            val withEntries = ApkContentScanner.withEntries(file) { entries, _ ->
                scanner.matchBundle(
                    compiled,
                    file,
                    entries,
                    ApkContentScanner.MAX_TOTAL_ENTRY_BYTES
                )
            }
            assertFalse("ZIP entry scan must complete", withEntries.truncated)
            assertTrue(withEntries.matches.any { it.ruleName == "CompressedEntry" })
        } finally {
            compiled.close()
            file.delete()
        }
    }

    private fun assertRuleMatch(rule: String, content: ByteArray, expected: Boolean) {
        val parsed = parser.parseSource(rule)
        assertEquals("rule should parse before native compilation", 1, parsed.rules.size)
        assertEquals(0, parsed.unparsableRules)
        assertEquals(0, parsed.unsupportedStrings)

        val file = File.createTempFile(
            "xsec-yara-native-",
            ".bin",
            InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        )
        try {
            file.writeBytes(content)
            val outcome = scanner.match(file, parsed.rules)
            assertFalse("native scan must complete", outcome.truncated)
            assertEquals(expected, outcome.matches.any { it.ruleName == parsed.rules.single().name })
        } finally {
            file.delete()
        }
    }
}
