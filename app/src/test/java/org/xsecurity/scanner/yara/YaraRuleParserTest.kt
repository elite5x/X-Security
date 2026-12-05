package org.xsecurity.scanner.yara

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Parser regresyon testleri. Her biri, onceki satir-bazli parserin sessizce kaybettigi
 * bir kural seklini dogrudan sariya baglar.
 */
class YaraRuleParserTest {

    private val parser = YaraRuleParser()

    @Test
    fun anyOfThemConditionIsParsedAndNotForcedToAll() {
        val set = parser.parseSource(
            """
            rule Demo {
                strings:
                    ${'$'}a = "malware"
                    ${'$'}b = "c2"
                condition:
                    any of them
            }
            """.trimIndent()
        )

        assertEquals(1, set.rules.size)
        val rule = set.rules.single()
        assertEquals("Demo", rule.name)
        assertEquals(listOf("a", "b"), rule.strings.map { it.identifier })
        assertSame(YaraCondition.AnyOfThem, rule.condition)
        assertFalse(rule.approximateCondition)
        assertEquals(0, set.unparsableRules)
    }

    @Test
    fun privateAndGlobalRulesAreRecognised() {
        val set = parser.parseSource(
            """
            private rule Helper {
                strings:
                    ${'$'}a = "internal"
                condition:
                    ${'$'}a
            }
            global rule Guard {
                strings:
                    ${'$'}x = "guard"
                condition:
                    all of them
            }
            """.trimIndent()
        )

        assertEquals(listOf("Helper", "Guard"), set.rules.map { it.name })
        assertTrue(set.rules[0].condition is YaraCondition.OrTerms)
        assertSame(YaraCondition.AllOfThem, set.rules[1].condition)
    }

    @Test
    fun singleLineRuleIsNotDropped() {
        val set = parser.parseSource(
            "rule Compact { strings: ${'$'}a = \"inline\" condition: any of them }"
        )
        assertEquals(1, set.rules.size)
        assertEquals("inline", String(set.rules.single().strings.single().bytes, Charsets.UTF_8))
    }

    @Test
    fun hexStringsAreCompiledWithWildcardMask() {
        val set = parser.parseSource(
            """
            rule Hexy {
                strings:
                    ${'$'}d = { 64 65 78 0a ?? ?? ?? ?? }
                condition:
                    any of them
            }
            """.trimIndent()
        )

        val declaration = set.rules.single().strings.single()
        assertFalse("hex string isText olmamali", declaration.isText)
        assertEquals("dex\n", String(declaration.bytes.copyOfRange(0, 4), Charsets.ISO_8859_1))
        assertTrue("6. bayt joker olmali", declaration.bytes[4] == 0.toByte())
        assertEquals(4, declaration.mask!!.count { it == 0.toByte() })
    }

    @Test
    fun escapeSequencesIncludingHexByteAreDecoded() {
        val set = parser.parseSource(
            "rule Nl { strings: ${'$'}a = \"A\\tb\\x90C\" condition: ${'$'}a }"
        )
        val bytes = set.rules.single().strings.single().bytes
        // "A\tb\x90C" -> A, TAB, 'b', 0x90, C (5 bayt; \t ve \xNN kacislari cozulur).
        assertEquals(5, bytes.size)
        assertEquals('A'.code.toByte(), bytes[0])
        assertEquals('\t'.code.toByte(), bytes[1])
        assertEquals('b'.code.toByte(), bytes[2])
        assertEquals((-0x70).toByte(), bytes[3]) // 0x90 signed
        assertEquals('C'.code.toByte(), bytes[4])
    }

    @Test
    fun wideAndNocaseModifiersArePreserved() {
        val set = parser.parseSource(
            """
            rule Mods {
                strings:
                    ${'$'}a = "cmd.exe" wide nocase
                    ${'$'}b = "plain"
                    ${'$'}c = "both" ascii wide
                    ${'$'}d = "caseless" nocase
                condition:
                    any of them
            }
            """.trimIndent()
        )
        val byName = set.rules.single().strings.associateBy { it.identifier }

        // YARA semantigi: yalnizca `wide` verilirse ascii varyanti uretilmez.
        assertTrue(byName.getValue("a").wide)
        assertTrue(byName.getValue("a").nocase)
        assertFalse(byName.getValue("a").ascii)
        assertEquals(1, byName.getValue("a").variants().size)

        assertFalse(byName.getValue("b").wide)
        assertTrue(byName.getValue("b").ascii)
        assertEquals(1, byName.getValue("b").variants().size)

        assertTrue(byName.getValue("c").ascii)
        assertTrue(byName.getValue("c").wide)
        assertEquals(2, byName.getValue("c").variants().size)

        assertTrue(byName.getValue("d").nocase)
        assertTrue(byName.getValue("d").ascii)
        assertFalse(byName.getValue("d").wide)
    }

    @Test
    fun regexAndXorAreDelegatedWhileUnknownModifiersDisableTheRule() {
        val set = parser.parseSource(
            """
            rule RegexOnly {
                strings:
                    ${'$'}r = /botnet\.(com|net)/
                condition:
                    ${'$'}r
            }
            rule Xored {
                strings:
                    ${'$'}x = "secret" xor(1-255)
                condition:
                    any of them
            }
            rule Unsupported {
                strings:
                    ${'$'}bad = "value" nocasex
                condition:
                    any of them
            }
            rule Good {
                strings:
                    ${'$'}g = "ok"
                condition:
                    any of them
            }
            """.trimIndent()
        )

        assertEquals(listOf("RegexOnly", "Xored", "Good"), set.rules.map { it.name })
        assertTrue(set.rules.take(2).all { it.nativeStringSection != null })
        assertEquals(1, set.unsupportedStrings)
        assertEquals(1, set.unparsableRules)
        assertTrue(set.problems.any { it.contains("Unsupported") && it.contains("modifier") })
        assertTrue(set.isPartial)
    }

    @Test
    fun uintReadConditionsAreKeptWholeForYaraX() {
        val set = parser.parseSource(
            """
            rule IntegerHeader {
                strings:
                    ${'$'}a = "header-marker"
                    ${'$'}b = "payload-marker"
                condition:
                    uint32(0) == 0x04030201 and 2 of them
            }
            """.trimIndent()
        )

        assertEquals(1, set.rules.size)
        assertEquals(0, set.unparsableRules)
        val rule = set.rules.single()
        assertTrue(rule.condition === YaraCondition.NativeOnly)
        assertEquals("uint32(0) == 0x04030201 and 2 of them", rule.nativeCondition)
        assertTrue(rule.nativeStringSection!!.contains("header-marker"))
        assertTrue(rule.nativeStringSection!!.contains("payload-marker"))
    }

    @Test
    fun unsupportedConditionDisablesTheWholeRuleWithoutFallback() {
        val set = parser.parseSource(
            """
            rule Filesize {
                strings:
                    ${'$'}a = "needle"
                condition:
                    ${'$'}a and filesize > 100 and for all i in (1..2) : (${'$'}a at i)
            }
            rule Good {
                strings:
                    ${'$'}b = "valid"
                condition:
                    any of them
            }
            """.trimIndent()
        )
        assertEquals(listOf("Good"), set.rules.map { it.name })
        assertEquals(1, set.unparsableRules)
        assertEquals(0, set.approximateConditions)
        assertTrue(set.skippedRuleNames.contains("Filesize"))
        assertTrue(set.problems.any { it.contains("Filesize") && it.contains("condition") })
    }

    @Test
    fun regexXorBase64AndFullwordDeclarationsArePreservedForNativeMatching() {
        val set = parser.parseSource(
            """
            rule RegexPattern {
                strings:
                    ${'$'}re = /payload-[0-9]{2,4}/ ascii
                condition:
                    ${'$'}re
            }
            rule XorPattern {
                strings:
                    ${'$'}xor = "secret" xor(1-255)
                condition:
                    ${'$'}xor
            }
            rule Base64Pattern {
                strings:
                    ${'$'}b64 = "payload" base64
                condition:
                    ${'$'}b64
            }
            rule FullwordPattern {
                strings:
                    ${'$'}whole = "agent" fullword
                condition:
                    ${'$'}whole
            }
            """.trimIndent()
        )

        assertEquals(
            listOf("RegexPattern", "XorPattern", "Base64Pattern", "FullwordPattern"),
            set.rules.map { it.name }
        )
        assertEquals(0, set.unparsableRules)
        assertEquals(0, set.unsupportedStrings)
        assertTrue(set.rules.all { it.nativeStringSection != null })
        assertTrue(set.rules.map { it.stringIdentifiers }.flatten().containsAll(listOf("re", "xor", "b64", "whole")))
    }

    @Test
    fun regexCommentsInsideCharacterClassesArePreservedForNativeCompilation() {
        val set = parser.parseSource(
            """
            rule SlashCharacterClass {
                strings:
                    ${'$'}re = /path[//]marker/
                condition:
                    ${'$'}re
            }
            """.trimIndent()
        )
        assertEquals(1, set.rules.size)
        assertTrue(set.rules.single().nativeStringSection!!.contains("/path[//]marker/"))
    }

    @Test
    fun conditionReferencingAnUndefinedStringDisablesOnlyThatRule() {
        val set = parser.parseSource(
            """
            rule BrokenCondition {
                strings:
                    ${'$'}a = "present"
                condition:
                    ${'$'}missing
            }
            rule BrokenWildcard {
                strings:
                    ${'$'}a = "present"
                condition:
                    any of (${'$'}missing*)
            }
            rule Good {
                strings:
                    ${'$'}b = "valid"
                condition:
                    any of them
            }
            """.trimIndent()
        )
        assertEquals(listOf("Good"), set.rules.map { it.name })
        assertEquals(2, set.unparsableRules)
        assertTrue(set.problems.any { it.contains("BrokenCondition") && it.contains("undefined") })
        assertTrue(set.problems.any { it.contains("BrokenWildcard") && it.contains("undefined") })
    }

    @Test
    fun malformedHexAndRegexDeclarationsAreReportedAndDisableTheirRules() {
        val set = parser.parseSource(
            """
            rule BadHex {
                strings:
                    ${'$'}hex = { 41 4?x }
                condition:
                    ${'$'}hex
            }
            rule UnsupportedHex {
                strings:
                    ${'$'}hex = { 41 [1-2] 42 }
                condition:
                    ${'$'}hex
            }
            rule BadRegex {
                strings:
                    ${'$'}re = /unterminated
                condition:
                    ${'$'}re
            }
            rule Good {
                strings:
                    ${'$'}ok = "safe"
                condition:
                    any of them
            }
            """.trimIndent()
        )

        assertEquals(listOf("Good"), set.rules.map { it.name })
        assertEquals(3, set.unparsableRules)
        assertEquals(3, set.unsupportedStrings)
        assertTrue(set.problems.any { it.contains("BadHex") && it.contains("malformed hex") })
        assertTrue(set.problems.any { it.contains("UnsupportedHex") && it.contains("unsupported hex") })
        assertTrue(set.problems.any { it.contains("BadRegex") && it.contains("malformed regex") })
    }

    @Test
    fun malformedModifierDeclarationDisablesItsRule() {
        val set = parser.parseSource(
            """
            rule Broken {
                strings:
                    ${'$'}a = "payload" xor(1-
                condition:
                    ${'$'}a
            }
            rule Good {
                strings:
                    ${'$'}b = "safe"
                condition:
                    any of them
            }
            """.trimIndent()
        )
        assertEquals(listOf("Good"), set.rules.map { it.name })
        assertEquals(1, set.unparsableRules)
        assertEquals(1, set.unsupportedStrings)
        assertTrue(set.problems.any { it.contains("Broken") && it.contains("modifier") })
    }

    @Test
    fun aPartiallyUnsupportedStringSectionDisablesTheWholeRule() {
        val set = parser.parseSource(
            """
            rule Partial {
                strings:
                    ${'$'}supported = "needle"
                    ${'$'}unsupported = "secret" nocasex
                condition:
                    ${'$'}supported
            }
            rule Good {
                strings:
                    ${'$'}ok = "safe"
                condition:
                    any of them
            }
            """.trimIndent()
        )
        assertEquals(listOf("Good"), set.rules.map { it.name })
        assertEquals(1, set.unparsableRules)
        assertEquals(1, set.unsupportedStrings)
        assertTrue(set.problems.any { it.contains("Partial") && it.contains("rule disabled") })
    }

    @Test
    fun countOfThemAndSelectorListsAreUnderstood() {
        val two = parser.parseSource(
            "rule N { strings: ${'$'}a = \"1\" ${'$'}b = \"2\" ${'$'}c = \"3\" condition: 2 of them }"
        ).rules.single()
        assertTrue(two.condition is YaraCondition.CountOfThem)
        assertEquals(2, (two.condition as YaraCondition.CountOfThem).count)

        val prefixed = parser.parseSource(
            "rule P { strings: ${'$'}aa = \"1\" ${'$'}ab = \"2\" ${'$'}z = \"3\" " +
                "condition: any of (${'$'}a*) }"
        ).rules.single()
        val ofThem = prefixed.condition as YaraCondition.OfThem
        assertEquals(listOf("a*"), ofThem.selectors)
        assertTrue(ofThem.evaluate(setOf("aa"), setOf("aa", "ab", "z")))
        assertFalse(ofThem.evaluate(setOf("z"), setOf("aa", "ab", "z")))
    }

    @Test
    fun commentsAndNestedBracesDoNotBreakRuleSplitting() {
        val set = parser.parseSource(
            """
            // leading comment
            import "pe"
            /* block
               comment with "quote" and } brace */
            rule AfterComments {
                strings:
                    ${'$'}a = "found"   // trailing comment
                condition:
                    any of them
            }
            """.trimIndent()
        )
        assertEquals(listOf("AfterComments"), set.rules.map { it.name })
        assertEquals(0, set.unparsableRules)
    }

    @Test
    fun metaDescriptionIsCaptured() {
        val set = parser.parseSource(
            """
            rule WithMeta {
                meta:
                    description = "aciklama burada \"kasnakli\""
                    author = "x"
                strings:
                    ${'$'}a = "m"
                condition:
                    any of them
            }
            """.trimIndent()
        )
        assertEquals("aciklama burada \"kasnakli\"", set.rules.single().description)
    }

    @Test
    fun tagsAfterRuleNameAreSkipped() {
        val set = parser.parseSource(
            "rule Tagged : rat android 1 {\n strings:\n  ${'$'}a = \"x\"\n condition:\n  any of them\n}"
        )
        assertEquals("Tagged", set.rules.single().name)
    }
}
