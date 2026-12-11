package org.xsecurity.scanner.device

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtectionBootPolicyTest {
    @Test
    fun alwaysModeRestartsBehavioralEdrEvenWithoutAllFilesAccessBeforeAndroid15() {
        val plan = ProtectionBootPolicy.plan(
            mode = ProtectionMode.ALWAYS,
            hasAllFilesAccess = false,
            sdkInt = 34
        )

        assertFalse(plan.startRealtimeProtection)
        assertTrue(plan.startBehavioralEdr)
        assertFalse(plan.deferUntilAppOpened)
    }

    @Test
    fun android15DefersBothDataSyncServicesUntilTheAppIsOpened() {
        val plan = ProtectionBootPolicy.plan(
            mode = ProtectionMode.ALWAYS,
            hasAllFilesAccess = true,
            sdkInt = 35
        )

        assertFalse(plan.startRealtimeProtection)
        assertFalse(plan.startBehavioralEdr)
        assertTrue(plan.deferUntilAppOpened)
    }

    @Test
    fun nonAlwaysModesDoNotStartBootServices() {
        for (mode in listOf(ProtectionMode.INSTALL_ONLY, ProtectionMode.OFF)) {
            val plan = ProtectionBootPolicy.plan(
                mode = mode,
                hasAllFilesAccess = true,
                sdkInt = 34
            )
            assertFalse(plan.startRealtimeProtection)
            assertFalse(plan.startBehavioralEdr)
            assertFalse(plan.deferUntilAppOpened)
        }
    }
}
