package org.xsecurity.scanner.data

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import org.xsecurity.scanner.R
import org.xsecurity.scanner.autopilot.SystemPackageTreatment
import org.xsecurity.scanner.device.AppScanEntry
import org.xsecurity.scanner.engine.ScanResult
import org.xsecurity.scanner.engine.ScanStatus

/**
 * Tarama ilerlemesi ve sonuc bildirimi.
 *
 * Onceki surumde worker sonuclari yalnizca `outputData`'ya yaziyordu; UI sonucu
 * okumadigi icin taramanin cikti kayboluyordu. Bildirim, uygulamanin "taramam
 * bitti, su bulundu" diyebildigi tek kalici kanaldi.
 */
object ScanNotifications {

    private const val CHANNEL_ID = "xsec_scan_status"
    private const val NOTIFICATION_ID = 4201
    private const val SHIELD_ID_BASE = 50000

    fun ensureChannel(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.notif_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = context.getString(R.string.notif_channel_description)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    fun showProgress(context: Context, fileName: String, fraction: Float) {
        val percent = (fraction.coerceIn(0f, 1f) * 100f).toInt()
        val notification = base(context)
            .setContentTitle(context.getString(R.string.notif_scanning_title))
            .setContentText(fileName)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setProgress(100, percent, percent <= 0)
            .build()
        notify(context, notification)
    }

    fun showResult(context: Context, result: ScanResult) {
        val title: String
        val body: String
        val importance: Int
        val coverageNotice = if (!result.isComplete || result.partialScan) {
            buildString {
                append("\n\n")
                append(context.getString(R.string.notif_result_coverage_note))
                result.errorMessage?.takeIf { it.isNotBlank() }?.let {
                    append("\n")
                    append(it)
                }
            }
        } else {
            ""
        }
        when {
            result.hasActionableThreats -> {
                title = context.getString(R.string.notif_threats_title, result.actionableThreats.size)
                val indicatorNotice = if (result.indicatorThreats.isNotEmpty()) {
                    "\n\n" + context.getString(R.string.notif_packer_indicator_notice)
                } else {
                    ""
                }
                body = result.actionableThreats.take(3).joinToString(", ") { it.name } + indicatorNotice + coverageNotice
                importance = NotificationManager.IMPORTANCE_HIGH
            }
            result.hasFindings -> {
                title = context.getString(R.string.notif_indicator_title, result.threats.size)
                body = context.getString(
                    R.string.notif_indicator_body,
                    result.fileName,
                    result.threats.take(3).joinToString(", ") { it.name }
                ) + coverageNotice
                importance = NotificationManager.IMPORTANCE_LOW
            }
            result.partialScan || (result.status != ScanStatus.FAILED && !result.isComplete) -> {
                title = context.getString(R.string.notif_partial_title)
                body = context.getString(R.string.notif_partial_body) +
                    (result.errorMessage?.let { "\n\n" + it } ?: "")
                importance = NotificationManager.IMPORTANCE_DEFAULT
            }
            result.status == ScanStatus.FAILED -> {
                title = context.getString(R.string.notif_failed_title)
                body = result.errorMessage ?: context.getString(R.string.notif_failed_body)
                importance = NotificationManager.IMPORTANCE_DEFAULT
            }
            else -> {
                title = context.getString(R.string.notif_clean_title)
                body = context.getString(R.string.notif_clean_body, result.fileName)
                importance = NotificationManager.IMPORTANCE_LOW
            }
        }
        val builder = base(context)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setOngoing(false)
            .setOnlyAlertOnce(false)
            .setAutoCancel(true)
            .setSmallIcon(R.drawable.ic_stat_shield)
        if (importance >= NotificationManager.IMPORTANCE_HIGH) {
            builder.setPriority(NotificationCompat.PRIORITY_HIGH)
        }
        notify(context, builder.build())
    }

    /**
     * Kurulu uygulama taramasi ozeti. Tehdit varsa yuksek oncelik + ilk enfekte paket
     * icin sistem kaldirma ekranini acan eylem (sessiz kaldirma yok; kullanici onaylar).
     */
    fun showDeviceScanResult(context: Context, entries: List<AppScanEntry>) {
        val flagged = entries.filter { it.hasFindings }
        val infected = entries.filter { it.hasActionableThreats }
        val indicators = flagged.filterNot { it.hasActionableThreats }
        val hasPackerIndicators = flagged.any { it.hasPackerIndicators }
        val incomplete = entries.count { it.isFailed || it.partialScan }
        val builder = base(context)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setOngoing(false)
            .setOnlyAlertOnce(false)
            .setAutoCancel(true)
        if (flagged.isEmpty()) {
            val body = context.getString(R.string.notif_device_clean_body, entries.size, incomplete)
            val title = context.getString(
                if (incomplete > 0) R.string.notif_device_partial_title else R.string.notif_device_clean_title
            )
            builder.setContentTitle(title)
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
        } else {
            // P0 emergency brake: system / updated-system packages are reported, never actionable.
            val notice = context.getString(R.string.scan_result_system_package_notice)
            val incompleteNotice = if (incomplete > 0) {
                "\n\n" + context.getString(R.string.notif_device_incomplete_notice, incomplete)
            } else {
                ""
            }
            val packerNotice = if (hasPackerIndicators) {
                "\n\n" + context.getString(R.string.notif_packer_indicator_notice)
            } else {
                ""
            }
            val body = flagged.take(4).joinToString("\n") { entry ->
                val shownFindings = if (entry.hasActionableThreats) entry.actionableThreats else entry.threats
                val line = "${entry.label} (${entry.packageName}): " +
                    shownFindings.take(2).joinToString(", ") { it.name }
                if (SystemPackageTreatment.isSafelisted(entry.isSystemPackage)) "$line — $notice" else line
            } + incompleteNotice + packerNotice
            val title = if (infected.isNotEmpty()) {
                context.getString(R.string.notif_device_threats_title, infected.size)
            } else {
                context.getString(R.string.notif_device_indicators_title, indicators.size)
            }
            builder.setContentTitle(title)
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            if (infected.isNotEmpty()) {
                builder.setPriority(NotificationCompat.PRIORITY_HIGH)
                    .setCategory(NotificationCompat.CATEGORY_ALARM)
                infected.firstOrNull { SystemPackageTreatment.allowsRemovalActions(it.isSystemPackage) }
                    ?.let { actionable -> uninstallAction(context, actionable.packageName)?.let { builder.addAction(it) } }
            } else {
                builder.setSilent(true)
            }
        }
        notify(context, builder.build())
    }

    /**
     * Kurulum ani kalkani: yeni kurulan/guncellenen paket tehditli. Yuksek oncelik,
     * kaldirma eylemi ve "supheleniyorsaniz parolalarinizi degistirin" tavsiyesi.
     * Ayri bildirim kimligi: suren bir el taramasinin ilerleme bildirimini ezmez.
     */
    fun showInstallThreat(context: Context, entry: AppScanEntry) {
        val names = entry.actionableThreats.take(3).joinToString(", ") { it.name }
        // P0 emergency brake: an updated-system package can be flagged here too — report only.
        val safelistedSystem = SystemPackageTreatment.isSafelisted(entry.isSystemPackage)
        val packerNotice = if (entry.hasPackerIndicators) {
            "\n\n" + context.getString(R.string.notif_packer_indicator_notice)
        } else {
            ""
        }
        val systemNotice = if (safelistedSystem) {
            "\n\n" + context.getString(R.string.scan_result_system_package_notice) +
                " — " + context.getString(R.string.scan_result_system_package_detail)
        } else {
            ""
        }
        val coverageNotice = if (entry.isFailed || entry.partialScan) {
            "\n\n" + context.getString(R.string.notif_result_coverage_note) +
                (entry.errorMessage?.let { "\n" + it } ?: "")
        } else {
            ""
        }
        val body = context.getString(R.string.notif_shield_threat_body, entry.label, entry.packageName, names) +
            "\n\n" + context.getString(R.string.notif_shield_password_advice) + packerNotice + systemNotice + coverageNotice
        val builder = base(context)
            .setContentTitle(context.getString(R.string.notif_shield_threat_title, entry.label))
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setOngoing(false)
            .setOnlyAlertOnce(false)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
        if (SystemPackageTreatment.allowsRemovalActions(entry.isSystemPackage)) {
            uninstallAction(context, entry.packageName)?.let { builder.addAction(it) }
        }
        notifyOn(context, shieldNotificationId(entry.packageName), builder.build())
    }

    /**
     * Packer/protector marker found at install time. Informational only: no uninstall
     * action, no high-priority alarm, and no claim that the app is malicious.
     */
    fun showInstallIndicator(context: Context, entry: AppScanEntry) {
        val names = entry.threats.take(4).joinToString(", ") { it.name }
        val systemNotice = if (SystemPackageTreatment.isSafelisted(entry.isSystemPackage)) {
            "\n\n" + context.getString(R.string.scan_result_system_package_notice)
        } else {
            ""
        }
        val incompleteNotice = if (entry.isFailed || entry.partialScan) {
            "\n\n" + context.getString(R.string.notif_result_coverage_note) +
                (entry.errorMessage?.let { "\n" + it } ?: "")
        } else {
            ""
        }
        val body = context.getString(
            R.string.notif_install_indicator_body,
            entry.label,
            entry.packageName,
            names
        ) + systemNotice + incompleteNotice
        val notification = base(context)
            .setContentTitle(context.getString(R.string.notif_install_indicator_title, entry.label))
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setSilent(true)
            .setAutoCancel(true)
            .build()
        notifyOn(context, shieldNotificationId(entry.packageName), notification)
    }

    fun showInstallClean(context: Context, entry: AppScanEntry) {
        val body = context.getString(R.string.notif_shield_clean_body, entry.label, entry.packageName)
        val notification = base(context)
            .setContentTitle(context.getString(R.string.notif_shield_clean_title))
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setSilent(true)
            .setAutoCancel(true)
            .build()
        notifyOn(context, shieldNotificationId(entry.packageName), notification)
    }

    /**
     * Kismi tarama bilgisi: tehdit bulunamadi ama APK'nin bir kismi taranamadi;
     * bu yuzden sonuc "temiz" degil "dogrulanamadi" olarak sunulur. Sessiz ve
     * dusuk onceliklidir (tehdit degil), ancak gosterilmesi zorunludur.
     */
    fun showInstallPartial(context: Context, entry: AppScanEntry) {
        val body = context.getString(R.string.notif_shield_partial_body, entry.label, entry.packageName) +
            (entry.errorMessage?.let { "\n\n" + it } ?: "")
        val notification = base(context)
            .setContentTitle(context.getString(R.string.notif_shield_partial_title))
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setSilent(true)
            .setAutoCancel(true)
            .build()
        notifyOn(context, shieldNotificationId(entry.packageName), notification)
    }

    fun showInstallFailed(context: Context, entry: AppScanEntry) {
        val body = context.getString(
            R.string.notif_shield_failed_body,
            entry.packageName,
            entry.errorMessage ?: context.getString(R.string.notif_failed_body)
        )
        val notification = base(context)
            .setContentTitle(context.getString(R.string.notif_shield_failed_title))
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setSilent(true)
            .setAutoCancel(true)
            .build()
        notifyOn(context, shieldNotificationId(entry.packageName), notification)
    }

    /** Paket basina kararli, ana bildirimle cakismayan kimlik. */
    fun shieldNotificationId(packageName: String): Int =
        SHIELD_ID_BASE + (packageName.hashCode() and 0x7FFF)

    /** Sistem "uygulamayi kaldir" ekranina goturen eylem; sessiz kaldirma mumkun degildir. */
    fun uninstallAction(context: Context, packageName: String): NotificationCompat.Action? {
        val intent = ScanController.uninstallIntent(packageName)
        val pending = PendingIntent.getActivity(
            context,
            packageName.hashCode(),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Action.Builder(
            R.drawable.ic_stat_shield,
            context.getString(R.string.action_uninstall),
            pending
        ).build()
    }

    fun cancel(context: Context) {
        NotificationManagerCompat.from(context).cancel(NOTIFICATION_ID)
    }

    private fun base(context: Context): NotificationCompat.Builder =
        NotificationCompat.Builder(context, CHANNEL_ID)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openAppIntent(context))
            .setWhen(System.currentTimeMillis())

    private fun openAppIntent(context: Context): PendingIntent? {
        val launch = context.packageManager.getLaunchIntentForPackage(context.packageName) ?: return null
        return PendingIntent.getActivity(
            context,
            0,
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    private fun notify(context: Context, notification: Notification) = notifyOn(context, NOTIFICATION_ID, notification)

    private fun notifyOn(context: Context, id: Int, notification: Notification) {
        val manager = NotificationManagerCompat.from(context)
        if (!manager.areNotificationsEnabled()) return
        // API 33+ kullanicisi izin vermediyse sessizce atla; crash yerine izlenemez bildirim.
        try {
            manager.notify(id, notification)
        } catch (security: SecurityException) {
            // Android 13+ (API 33): bildirim izni istenmemis/reddedilmis olabilir.
            // Lint (MissingPermission) acik SecurityException ele alinmasini istiyor;
            // bildirim kritik olmadigindan sessizce atlanir.
        } catch (error: RuntimeException) {
            // Beklenmedik bildirim hatasi: uygulamayi bozmamak icin yut.
        }
    }
}
