package org.xsecurity.scanner.engine

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatClassificationTest {
    @Test
    fun identifiesShippedPackerMarkersAsIndicatorsNotActionableThreats() {
        val yaraMarker = ThreatMatch("YARA", "Android_Packer_Jiagu")
        val clamMarker = ThreatMatch("ClamAV", "Android.Packer.Jiagu")
        val actualSignature = ThreatMatch("YARA", "Android.Malware.Family")

        assertTrue(ThreatClassification.isPackerIndicator(yaraMarker))
        assertTrue(ThreatClassification.isPackerIndicator(clamMarker))
        assertTrue(ThreatClassification.isPackerIndicatorName("Calculator: Android_Packer_Jiagu"))
        assertFalse(ThreatClassification.isPackerIndicator(actualSignature))
        assertFalse(ThreatClassification.hasActionableThreats(listOf(yaraMarker, clamMarker)))
        assertTrue(ThreatClassification.hasActionableThreats(listOf(yaraMarker, actualSignature)))
    }
}
