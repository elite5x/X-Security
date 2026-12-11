package org.xsecurity.scanner.device

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import org.xsecurity.scanner.edr.BehavioralEdrService
import org.xsecurity.scanner.edr.EdrAlertStore
import org.xsecurity.scanner.edr.EdrDiagnosticCode

/** Pure boot policy, separated so storage/API restrictions stay regression-testable. */
data class ProtectionBootPlan(
    val startRealtimeProtection: Boolean,
    val startBehavioralEdr: Boolean,
    val deferUntilAppOpened: Boolean
)

object ProtectionBootPolicy {
    fun plan(mode: ProtectionMode, hasAllFilesAccess: Boolean, sdkInt: Int): ProtectionBootPlan {
        if (mode != ProtectionMode.ALWAYS) {
            return ProtectionBootPlan(
                startRealtimeProtection = false,
                startBehavioralEdr = false,
                deferUntilAppOpened = false
            )
        }
        if (sdkInt >= 35) {
            // Android 15 blocks dataSync foreground services from BOOT_COMPLETED.
            return ProtectionBootPlan(
                startRealtimeProtection = false,
                startBehavioralEdr = false,
                deferUntilAppOpened = true
            )
        }
        return ProtectionBootPlan(
            startRealtimeProtection = hasAllFilesAccess,
            // Behavioral EDR reads AppOps/accessibility state, not shared storage.
            startBehavioralEdr = true,
            deferUntilAppOpened = false
        )
    }
}

/**
 * Restores "Always on" protection after reboot. Android 15 defers its dataSync
 * foreground services until the user opens the app. The behavioral EDR service
 * does not require all-files access on API 26-34 and must not be gated by it.
 */
class ProtectionBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val mode = ProtectionSettings.mode(context)
        if (mode != ProtectionMode.ALWAYS) return

        val sdkInt = Build.VERSION.SDK_INT
        val hasStorageAccess = sdkInt < 35 && StorageAccess.hasAllFilesAccess(context)
        val plan = ProtectionBootPolicy.plan(mode, hasStorageAccess, sdkInt)
        if (plan.deferUntilAppOpened) {
            EdrAlertStore.recordDiagnostic(
                context.applicationContext,
                EdrDiagnosticCode.BEHAVIOR_BOOT_DEFERRED_ANDROID_15
            )
            RealtimeProtectionService.showPausedNotification(context)
            return
        }
        if (plan.startRealtimeProtection) RealtimeProtectionService.start(context)
        if (plan.startBehavioralEdr) BehavioralEdrService.start(context)
    }
}
