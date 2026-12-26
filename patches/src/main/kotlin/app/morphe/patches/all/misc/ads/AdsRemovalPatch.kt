package app.morphe.patches.all.misc.ads

import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.patch
import java.util.logging.Logger

@Suppress("unused")
val adsRemovalPatch = patch(
    name = "Ads Removal",
    description = "Safely suppresses banner, interstitial, app-open, native, and ad-WebView advertisements from supported ad SDKs (AdMob, Meta, AppLovin MAX, Unity Ads, ironSource/LevelPlay, Vungle, Pangle, InMobi, Chartboost, Start.io, Mintegral, Yandex), collapses XML ad containers without deleting view IDs, disables ad-only manifest components, and preserves login, billing, playback, and downloads.",
    default = false,
) {
    category("Customization & Ad Blocking")

    val blockAdSdksOption = booleanOption(
        key = "blockAdSdks",
        default = true,
        title = "Block Ad SDK init/load/show calls",
        description = "Neutralizes supported third-party ad SDK initialization, banner, interstitial, app-open, and native ad loading calls while preserving unrelated app code and classes.",
        required = false,
    )

    val suppressRewardedOption = booleanOption(
        key = "suppressRewardedAds",
        default = false,
        title = "Suppress rewarded video ads",
        description = "Optional. Disabled by default so features/downloads unlocked via rewarded videos do not stall waiting for reward callbacks.",
        required = false,
    )

    val collapseLayoutsOption = booleanOption(
        key = "collapseAdLayouts",
        default = true,
        title = "Collapse XML ad containers",
        description = "Sets known ad container views in res/layout*/*.xml to 0dp / gone while keeping android:id intact so ViewBinding and findViewById never crash.",
        required = false,
    )

    val disableComponentsOption = booleanOption(
        key = "disableAdComponents",
        default = true,
        title = "Disable ad manifest components & flags",
        description = "Sets android:enabled=\"false\" on known ad-only activities/services/receivers, updates ad measurement meta-data, and flips explicit ad-only bools.xml flags to false. Never deletes APPLICATION_ID meta-data.",
        required = false,
    )

    val blockWebViewOption = booleanOption(
        key = "blockAdWebViewUrls",
        default = true,
        title = "Block ad-only WebView URLs",
        description = "Neutralizes WebView.loadUrl calls targeting known ad-serving hostnames only (never touches OAuth, CDN, streaming, or general WebViews).",
        required = false,
    )

    val removeAdIdOption = booleanOption(
        key = "removeAdIdPermission",
        default = false,
        title = "Remove Advertising ID permissions",
        description = "Optional. Removes com.google.android.gms.permission.AD_ID and ACCESS_ADSERVICES_* permissions from AndroidManifest.xml.",
        required = false,
    )

    val detailedReportOption = booleanOption(
        key = "generateDetailedReport",
        default = true,
        title = "Generate Detailed Patch Report",
        description = "Logs full pre-patch and post-patch reports and writes summary audit metadata into AndroidManifest.xml.",
        required = false,
    )

    execute {
        val logger = Logger.getLogger("AdsRemoval")
        val config = AdsConfig(
            blockAdSdks = blockAdSdksOption.value != false,
            suppressRewardedAds = suppressRewardedOption.value == true,
            collapseAdLayouts = collapseLayoutsOption.value != false,
            disableAdComponents = disableComponentsOption.value != false,
            blockAdWebViewUrls = blockWebViewOption.value != false,
            removeAdIdPermission = removeAdIdOption.value == true,
            generateDetailedReport = detailedReportOption.value != false,
        )

        val report = AdsAnalyzer.analyze(config)
        if (config.generateDetailedReport) {
            AdsReportWriter.logPrePatchReport(report, config, logger)
        }

        val result = AdsPatcher.apply(report, config, logger)

        if (config.generateDetailedReport) {
            AdsReportWriter.logPostPatchReport(report, result, logger)
            AdsReportWriter.writeManifestAuditMetadata(result, logger)
        }
    }
}
