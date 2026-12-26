package app.morphe.patches.all.misc.ads

/**
 * User-configurable options for the Ads Removal patch.
 */
data class AdsConfig(
    val blockAdSdks: Boolean,
    val suppressRewardedAds: Boolean,
    val collapseAdLayouts: Boolean,
    val disableAdComponents: Boolean,
    val blockAdWebViewUrls: Boolean,
    val removeAdIdPermission: Boolean,
    val generateDetailedReport: Boolean,
)

enum class AdCategory(val label: String) {
    SDK_INIT("Ad SDK initialization"),
    BANNER("Banner advertisement"),
    INTERSTITIAL("Interstitial / full-screen advertisement"),
    APP_OPEN("App-open / startup advertisement"),
    NATIVE("Native / feed advertisement"),
    REWARDED("Rewarded video advertisement"),
    WEBVIEW_AD("Ad WebView endpoint"),
    LAYOUT_CONTAINER("Ad layout container (XML)"),
    MANIFEST_COMPONENT("Ad manifest activity/service/receiver"),
    MANIFEST_META("Ad measurement / optimization meta-data"),
    MANIFEST_PERMISSION("Advertising ID permission"),
    CONFIG_BOOL("Ad feature-flag bool resource"),
    PROMO_MARKER("Promotional / sponsored content marker"),
    NOTIFICATION_AD("Ad notification handler"),
}

enum class AdHandlingStatus(val label: String) {
    SAFE_SUPPRESS("SUPPRESSIBLE"),
    OPTIONAL("OPTIONAL"),
    PARTIAL("PARTIAL / INFORMATIONAL"),
    UNSUPPORTED("SERVER-SIDE / NOT REMOVABLE"),
}

sealed class AdEditKind {
    /**
     * Replaces an invocation instruction with NOP and, if a non-wide primitive
     * `move-result` immediately follows, replaces it with `const/4 vR, 0`.
     */
    data class NopInvoke(
        val moveResultIndex: Int? = null,
        val returnDescriptor: String = "V",
    ) : AdEditKind()
}

data class AdEditTarget(
    val classType: String,
    val methodSignature: String,
    val instructionIndex: Int,
    val category: AdCategory,
    val sdkName: String,
    val detail: String,
    val kind: AdEditKind,
    val requiresDeadPayloadSanitize: Boolean = false,
)

data class LayoutAdTarget(
    val relativePath: String,
    val matchedTags: List<String>,
)

data class ManifestAdTarget(
    val componentType: String,
    val componentName: String,
    val category: AdCategory,
    val action: String,
)

data class AdFinding(
    val category: AdCategory,
    val status: AdHandlingStatus,
    val sdkName: String,
    val location: String,
    val detail: String,
)

data class AdsAnalysisReport(
    val packageName: String,
    val scannedClasses: Int,
    val skippedFrameworkClasses: Int,
    val detectedSdks: Set<String>,
    val editTargets: List<AdEditTarget>,
    val layoutTargets: List<LayoutAdTarget>,
    val manifestTargets: List<ManifestAdTarget>,
    val boolConfigKeys: List<String>,
    val findings: List<AdFinding>,
) {
    val suppressibleCount: Int
        get() = findings.count { it.status == AdHandlingStatus.SAFE_SUPPRESS }

    val partialCount: Int
        get() = findings.count { it.status == AdHandlingStatus.PARTIAL }

    val unsupportedCount: Int
        get() = findings.count { it.status == AdHandlingStatus.UNSUPPORTED }
}

data class AdsPatchResult(
    val sdkInitsNeutralized: Int = 0,
    val bannersNeutralized: Int = 0,
    val interstitialsNeutralized: Int = 0,
    val appOpenNeutralized: Int = 0,
    val nativeNeutralized: Int = 0,
    val rewardedNeutralized: Int = 0,
    val webViewAdsNeutralized: Int = 0,
    val layoutsCollapsed: Int = 0,
    val manifestComponentsDisabled: Int = 0,
    val manifestMetaUpdated: Int = 0,
    val permissionsRemoved: Int = 0,
    val boolFlagsDisabled: Int = 0,
    val modifiedClasses: Int = 0,
    val verifiedEdits: Int = 0,
    val failedVerifications: Int = 0,
    val skippedTargets: Int = 0,
) {
    val totalBytecodePatched: Int
        get() = sdkInitsNeutralized + bannersNeutralized + interstitialsNeutralized +
            appOpenNeutralized + nativeNeutralized + rewardedNeutralized + webViewAdsNeutralized

    val totalResourcePatched: Int
        get() = layoutsCollapsed + manifestComponentsDisabled + manifestMetaUpdated +
            permissionsRemoved + boolFlagsDisabled
}
