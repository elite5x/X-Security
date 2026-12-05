package org.xsecurity.scanner.edr

import android.content.Context
import androidx.core.content.edit

/** Trusted foreground package policy shared by the EDR monitors. */
object TrustedPackagePolicy {

    /** System UI, this app, and common Android/OEM launchers must never seed an EDR alert. */
    val BUILT_IN_PACKAGES: Set<String> = setOf(
        "com.android.systemui",
        "org.xsecurity.scanner",
        "android",
        "com.android.launcher",
        "com.android.launcher3",
        "com.google.android.apps.nexuslauncher",
        "com.miui.home",
        "com.samsung.android.app.launcher",
        "com.huawei.android.launcher"
    )

    private val PACKAGE_NAME = Regex("^[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+$")
    private val GENERIC_VIEW_CLASSES = setOf(
        "View",
        "ViewGroup",
        "FrameLayout",
        "android.view.View",
        "android.view.ViewGroup",
        "android.widget.FrameLayout"
    )

    /** Exact package-name match; the installed app id is included for flavored builds. */
    fun isTrusted(
        packageName: String?,
        ownPackage: String? = null,
        customPackages: Iterable<String> = emptyList()
    ): Boolean {
        val candidate = packageName?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        if (candidate == ownPackage?.trim()) return true
        if (candidate in BUILT_IN_PACKAGES) return true
        return candidate in normalizeCustomPackages(customPackages)
    }

    /** Package IDs are validated before persistence so arbitrary strings cannot widen the policy. */
    fun normalizeCustomPackage(value: String): String? {
        val candidate = value.trim()
        if (!PACKAGE_NAME.matches(candidate) || candidate in BUILT_IN_PACKAGES) return null
        return candidate
    }

    fun normalizeCustomPackages(values: Iterable<String>): Set<String> =
        values.mapNotNull(::normalizeCustomPackage).toSortedSet()

    /** Generic Android container/view class names are never an overlay signal. */
    fun isGenericViewClass(className: String?): Boolean {
        val value = className?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        // Match framework class IDs (and bare names from OEM/test events) exactly. A custom
        // class merely named FrameLayout must not become a blanket EDR exclusion.
        return value in GENERIC_VIEW_CLASSES
    }
}

/**
 * Persistent user/enterprise extension to the hard-coded EDR trusted-package list.
 * Built-in entries cannot be removed; callers can add or remove only validated package IDs.
 */
object TrustedPackagesStore {

    private const val PREFS = "xsec_edr_trusted_packages"
    private const val KEY_CUSTOM_PACKAGES = "custom_packages"

    fun customPackages(context: Context): Set<String> =
        preferences(context).getStringSet(KEY_CUSTOM_PACKAGES, emptySet())
            .orEmpty()
            .let(TrustedPackagePolicy::normalizeCustomPackages)

    fun isTrusted(context: Context, packageName: String?): Boolean =
        TrustedPackagePolicy.isTrusted(
            packageName = packageName,
            ownPackage = context.packageName,
            customPackages = customPackages(context)
        )

    /** Returns false when already present; invalid IDs throw for clear UI/API feedback. */
    fun addCustomPackage(context: Context, packageName: String): Boolean {
        val normalized = TrustedPackagePolicy.normalizeCustomPackage(packageName)
            ?: throw IllegalArgumentException("Invalid or built-in Android package name")
        val updated = customPackages(context).toMutableSet()
        if (!updated.add(normalized)) return false
        preferences(context).edit { putStringSet(KEY_CUSTOM_PACKAGES, updated.toSet()) }
        return true
    }

    /** Built-ins cannot be removed. Returns false for invalid or absent entries. */
    fun removeCustomPackage(context: Context, packageName: String): Boolean {
        val normalized = TrustedPackagePolicy.normalizeCustomPackage(packageName) ?: return false
        val updated = customPackages(context).toMutableSet()
        if (!updated.remove(normalized)) return false
        preferences(context).edit { putStringSet(KEY_CUSTOM_PACKAGES, updated.toSet()) }
        return true
    }

    private fun preferences(context: Context) = context.applicationContext
        .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
