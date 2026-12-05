package org.xsecurity.scanner.edr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TrustedPackagePolicyTest {

    @Test
    fun builtInTrustedPackagesAreMatchedExactly() {
        TrustedPackagePolicy.BUILT_IN_PACKAGES.forEach { packageName ->
            assertTrue("$packageName should be trusted", TrustedPackagePolicy.isTrusted(packageName))
        }
        assertFalse(TrustedPackagePolicy.isTrusted("com.android.systemui.evil"))
        assertFalse(TrustedPackagePolicy.isTrusted("com.example.unknown"))
    }

    @Test
    fun currentApplicationIdIsTrustedForFlavoredBuilds() {
        assertTrue(
            TrustedPackagePolicy.isTrusted(
                packageName = "org.xsecurity.scanner.rom",
                ownPackage = "org.xsecurity.scanner.rom"
            )
        )
    }

    @Test
    fun customPackagesCanExtendThePolicyAndAreValidated() {
        val custom = TrustedPackagePolicy.normalizeCustomPackage("  com.example.enterprise.agent  ")
        assertEquals("com.example.enterprise.agent", custom)
        assertTrue(
            TrustedPackagePolicy.isTrusted(
                packageName = "com.example.enterprise.agent",
                customPackages = setOf("com.example.enterprise.agent")
            )
        )
        assertNull(TrustedPackagePolicy.normalizeCustomPackage("not a package"))
        assertNull(TrustedPackagePolicy.normalizeCustomPackage("com.android.systemui"))
        assertEquals(
            setOf("com.example.a", "com.example.z"),
            TrustedPackagePolicy.normalizeCustomPackages(
                listOf("com.example.z", "bad value", "com.example.a", "android")
            )
        )
    }

    @Test
    fun genericAndroidViewClassesAreNeverOverlayEvidence() {
        listOf("android.view.View", "android.view.ViewGroup", "android.widget.FrameLayout").forEach {
            assertTrue("$it should be ignored", TrustedPackagePolicy.isGenericViewClass(it))
            assertFalse(OverlayPolicy.isOverlayLikeClass(it))
            assertFalse(
                OverlayPolicy.shouldFlag(
                    eventPackage = "com.example.attacker",
                    eventClass = it,
                    lastSensitivePackage = "com.android.settings",
                    elapsedSinceSensitiveMillis = 100L,
                    ownPackage = "org.xsecurity.scanner"
                )
            )
        }
        assertFalse(TrustedPackagePolicy.isGenericViewClass("com.example.MyCustomView"))
        assertFalse(TrustedPackagePolicy.isGenericViewClass("com.example.FrameLayout"))
    }

    @Test
    fun trustedPackagesAreNeverSensitiveTargetsOrFlaggedEvents() {
        assertFalse(OverlayPolicy.isSensitivePackage("com.android.systemui", "org.xsecurity.scanner"))
        assertFalse(OverlayPolicy.isSensitivePackage("org.xsecurity.scanner", "org.xsecurity.scanner"))
        assertTrue(OverlayPolicy.isSensitivePackage("com.android.settings", "org.xsecurity.scanner"))
        assertFalse(
            OverlayPolicy.shouldFlag(
                eventPackage = "com.example.enterprise.agent",
                eventClass = "android.app.AlertDialog",
                lastSensitivePackage = "com.android.settings",
                elapsedSinceSensitiveMillis = 100L,
                ownPackage = "org.xsecurity.scanner",
                trustedPackages = setOf("com.example.enterprise.agent")
            )
        )
    }

    @Test
    fun thirdPartyOverlayLikeClassStillFlagsOverSensitiveSettings() {
        assertTrue(
            OverlayPolicy.shouldFlag(
                eventPackage = "com.example.attacker",
                eventClass = "com.example.AttackOverlayDialog",
                lastSensitivePackage = "com.android.settings",
                elapsedSinceSensitiveMillis = 100L,
                ownPackage = "org.xsecurity.scanner"
            )
        )
    }
}
