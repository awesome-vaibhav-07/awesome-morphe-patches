package app.morphe.patches.all.misc.ads

import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.packageMetadata
import app.morphe.patcher.patch.resourceFile
import app.morphe.patcher.patch.resourceXmlOrNull
import app.morphe.patcher.xml.XmlElement
import app.morphe.patches.all.misc.common.MalformedPayloadSanitizer
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference

/**
 * Static multidex, manifest, layout, and resource analyzer for supported ad SDKs,
 * ad containers, ad-serving WebView endpoints, and promotional markers.
 *
 * Strictly avoids login, billing, Firebase Core, playback, download, and general
 * networking components so unrelated application functionality remains intact.
 */
object AdsAnalyzer {
    private data class MethodRule(
        val sdkName: String,
        val definingClass: String,
        val methodName: String,
        val category: AdCategory,
        val isRewarded: Boolean = false,
        val matchPrefix: Boolean = false,
    )

    private val FRAMEWORK_PREFIXES = listOf(
        "Ljava/",
        "Ljavax/",
        "Lkotlin/",
        "Lkotlinx/",
        "Landroidx/",
        "Landroid/support/",
        "Ldalvik/",
        "Lsun/",
        "Lorg/intellij/",
        "Lorg/jetbrains/",
    )

    private val AD_METHOD_RULES = listOf(
        // Google AdMob / Google Mobile Ads / Ad Manager
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/MobileAds;", "initialize", AdCategory.SDK_INIT),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/BaseAdView;", "loadAd", AdCategory.BANNER),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/AdView;", "loadAd", AdCategory.BANNER),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/admanager/AdManagerAdView;", "loadAd", AdCategory.BANNER),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/doubleclick/PublisherAdView;", "loadAd", AdCategory.BANNER),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/AdLoader;", "loadAd", AdCategory.NATIVE),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/AdLoader;", "loadAds", AdCategory.NATIVE),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/interstitial/InterstitialAd;", "load", AdCategory.INTERSTITIAL),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/interstitial/InterstitialAd;", "show", AdCategory.INTERSTITIAL),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/InterstitialAd;", "loadAd", AdCategory.INTERSTITIAL),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/InterstitialAd;", "show", AdCategory.INTERSTITIAL),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/admanager/AdManagerInterstitialAd;", "load", AdCategory.INTERSTITIAL),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/doubleclick/PublisherInterstitialAd;", "loadAd", AdCategory.INTERSTITIAL),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/doubleclick/PublisherInterstitialAd;", "show", AdCategory.INTERSTITIAL),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/appopen/AppOpenAd;", "load", AdCategory.APP_OPEN),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/appopen/AppOpenAd;", "show", AdCategory.APP_OPEN),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/rewarded/RewardedAd;", "load", AdCategory.REWARDED, isRewarded = true),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/rewarded/RewardedAd;", "show", AdCategory.REWARDED, isRewarded = true),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/rewardedinterstitial/RewardedInterstitialAd;", "load", AdCategory.REWARDED, isRewarded = true),
        MethodRule("Google AdMob", "Lcom/google/android/gms/ads/rewardedinterstitial/RewardedInterstitialAd;", "show", AdCategory.REWARDED, isRewarded = true),

        // Meta / Facebook Audience Network
        MethodRule("Meta Audience Network", "Lcom/facebook/ads/AudienceNetworkAds;", "initialize", AdCategory.SDK_INIT),
        MethodRule("Meta Audience Network", "Lcom/facebook/ads/AdView;", "loadAd", AdCategory.BANNER),
        MethodRule("Meta Audience Network", "Lcom/facebook/ads/InterstitialAd;", "loadAd", AdCategory.INTERSTITIAL),
        MethodRule("Meta Audience Network", "Lcom/facebook/ads/InterstitialAd;", "show", AdCategory.INTERSTITIAL),
        MethodRule("Meta Audience Network", "Lcom/facebook/ads/NativeAdBase;", "loadAd", AdCategory.NATIVE),
        MethodRule("Meta Audience Network", "Lcom/facebook/ads/NativeAd;", "loadAd", AdCategory.NATIVE),
        MethodRule("Meta Audience Network", "Lcom/facebook/ads/NativeBannerAd;", "loadAd", AdCategory.NATIVE),
        MethodRule("Meta Audience Network", "Lcom/facebook/ads/RewardedVideoAd;", "loadAd", AdCategory.REWARDED, isRewarded = true),
        MethodRule("Meta Audience Network", "Lcom/facebook/ads/RewardedVideoAd;", "show", AdCategory.REWARDED, isRewarded = true),

        // AppLovin / MAX
        MethodRule("AppLovin MAX", "Lcom/applovin/sdk/AppLovinSdk;", "initializeSdk", AdCategory.SDK_INIT),
        MethodRule("AppLovin MAX", "Lcom/applovin/adview/AppLovinAdView;", "loadNextAd", AdCategory.BANNER),
        MethodRule("AppLovin MAX", "Lcom/applovin/mediation/ads/MaxAdView;", "loadAd", AdCategory.BANNER),
        MethodRule("AppLovin MAX", "Lcom/applovin/mediation/ads/MaxInterstitialAd;", "loadAd", AdCategory.INTERSTITIAL),
        MethodRule("AppLovin MAX", "Lcom/applovin/mediation/ads/MaxInterstitialAd;", "showAd", AdCategory.INTERSTITIAL),
        MethodRule("AppLovin MAX", "Lcom/applovin/mediation/ads/MaxAppOpenAd;", "loadAd", AdCategory.APP_OPEN),
        MethodRule("AppLovin MAX", "Lcom/applovin/mediation/ads/MaxAppOpenAd;", "showAd", AdCategory.APP_OPEN),
        MethodRule("AppLovin MAX", "Lcom/applovin/mediation/nativeAds/MaxNativeAdLoader;", "loadAd", AdCategory.NATIVE),
        MethodRule("AppLovin MAX", "Lcom/applovin/mediation/ads/MaxRewardedAd;", "loadAd", AdCategory.REWARDED, isRewarded = true),
        MethodRule("AppLovin MAX", "Lcom/applovin/mediation/ads/MaxRewardedAd;", "showAd", AdCategory.REWARDED, isRewarded = true),

        // Unity Ads
        MethodRule("Unity Ads", "Lcom/unity3d/ads/UnityAds;", "initialize", AdCategory.SDK_INIT),
        MethodRule("Unity Ads", "Lcom/unity3d/ads/UnityAds;", "load", AdCategory.INTERSTITIAL),
        MethodRule("Unity Ads", "Lcom/unity3d/ads/UnityAds;", "show", AdCategory.INTERSTITIAL),
        MethodRule("Unity Ads", "Lcom/unity3d/services/banners/BannerView;", "load", AdCategory.BANNER),

        // ironSource / LevelPlay
        MethodRule("ironSource / LevelPlay", "Lcom/ironsource/mediationsdk/IronSource;", "init", AdCategory.SDK_INIT),
        MethodRule("ironSource / LevelPlay", "Lcom/ironsource/mediationsdk/IronSource;", "loadInterstitial", AdCategory.INTERSTITIAL),
        MethodRule("ironSource / LevelPlay", "Lcom/ironsource/mediationsdk/IronSource;", "showInterstitial", AdCategory.INTERSTITIAL),
        MethodRule("ironSource / LevelPlay", "Lcom/ironsource/mediationsdk/IronSource;", "loadBanner", AdCategory.BANNER),
        MethodRule("ironSource / LevelPlay", "Lcom/ironsource/mediationsdk/IronSource;", "showRewardedVideo", AdCategory.REWARDED, isRewarded = true),
        MethodRule("ironSource / LevelPlay", "Lcom/unity3d/mediation/interstitial/LevelPlayInterstitialAd;", "loadAd", AdCategory.INTERSTITIAL),
        MethodRule("ironSource / LevelPlay", "Lcom/unity3d/mediation/interstitial/LevelPlayInterstitialAd;", "showAd", AdCategory.INTERSTITIAL),
        MethodRule("ironSource / LevelPlay", "Lcom/unity3d/mediation/rewarded/LevelPlayRewardedAd;", "loadAd", AdCategory.REWARDED, isRewarded = true),
        MethodRule("ironSource / LevelPlay", "Lcom/unity3d/mediation/rewarded/LevelPlayRewardedAd;", "showAd", AdCategory.REWARDED, isRewarded = true),

        // Vungle / Liftoff
        MethodRule("Vungle / Liftoff", "Lcom/vungle/ads/VungleAds;", "init", AdCategory.SDK_INIT),
        MethodRule("Vungle / Liftoff", "Lcom/vungle/ads/InterstitialAd;", "load", AdCategory.INTERSTITIAL),
        MethodRule("Vungle / Liftoff", "Lcom/vungle/ads/InterstitialAd;", "play", AdCategory.INTERSTITIAL),
        MethodRule("Vungle / Liftoff", "Lcom/vungle/ads/VungleBannerView;", "load", AdCategory.BANNER),
        MethodRule("Vungle / Liftoff", "Lcom/vungle/ads/NativeAd;", "load", AdCategory.NATIVE),
        MethodRule("Vungle / Liftoff", "Lcom/vungle/ads/RewardedAd;", "load", AdCategory.REWARDED, isRewarded = true),
        MethodRule("Vungle / Liftoff", "Lcom/vungle/ads/RewardedAd;", "play", AdCategory.REWARDED, isRewarded = true),

        // Pangle / ByteDance
        MethodRule("Pangle", "Lcom/bytedance/sdk/openadsdk/api/init/PAGSdk;", "init", AdCategory.SDK_INIT),
        MethodRule("Pangle", "Lcom/bytedance/sdk/openadsdk/api/banner/PAGBannerAd;", "loadAd", AdCategory.BANNER),
        MethodRule("Pangle", "Lcom/bytedance/sdk/openadsdk/api/interstitial/PAGInterstitialAd;", "loadAd", AdCategory.INTERSTITIAL),
        MethodRule("Pangle", "Lcom/bytedance/sdk/openadsdk/api/open/PAGAppOpenAd;", "loadAd", AdCategory.APP_OPEN),
        MethodRule("Pangle", "Lcom/bytedance/sdk/openadsdk/api/nativeAd/PAGNativeAd;", "loadAd", AdCategory.NATIVE),
        MethodRule("Pangle", "Lcom/bytedance/sdk/openadsdk/api/reward/PAGRewardedAd;", "loadAd", AdCategory.REWARDED, isRewarded = true),

        // InMobi
        MethodRule("InMobi", "Lcom/inmobi/sdk/InMobiSdk;", "init", AdCategory.SDK_INIT),
        MethodRule("InMobi", "Lcom/inmobi/ads/InMobiBanner;", "load", AdCategory.BANNER),
        MethodRule("InMobi", "Lcom/inmobi/ads/InMobiInterstitial;", "load", AdCategory.INTERSTITIAL),
        MethodRule("InMobi", "Lcom/inmobi/ads/InMobiInterstitial;", "show", AdCategory.INTERSTITIAL),
        MethodRule("InMobi", "Lcom/inmobi/ads/InMobiNative;", "load", AdCategory.NATIVE),

        // Chartboost
        MethodRule("Chartboost", "Lcom/chartboost/sdk/Chartboost;", "startWithAppId", AdCategory.SDK_INIT),
        MethodRule("Chartboost", "Lcom/chartboost/sdk/ads/Interstitial;", "cache", AdCategory.INTERSTITIAL),
        MethodRule("Chartboost", "Lcom/chartboost/sdk/ads/Interstitial;", "show", AdCategory.INTERSTITIAL),
        MethodRule("Chartboost", "Lcom/chartboost/sdk/ads/Banner;", "cache", AdCategory.BANNER),
        MethodRule("Chartboost", "Lcom/chartboost/sdk/ads/Banner;", "show", AdCategory.BANNER),

        // Start.io / StartApp
        MethodRule("Start.io / StartApp", "Lcom/startapp/sdk/adsbase/StartAppSDK;", "init", AdCategory.SDK_INIT),
        MethodRule("Start.io / StartApp", "Lcom/startapp/sdk/adsbase/StartAppAd;", "loadAd", AdCategory.INTERSTITIAL),
        MethodRule("Start.io / StartApp", "Lcom/startapp/sdk/adsbase/StartAppAd;", "showAd", AdCategory.INTERSTITIAL),

        // Mintegral
        MethodRule("Mintegral", "Lcom/mbridge/msdk/out/MBInterstitialHandler;", "load", AdCategory.INTERSTITIAL),
        MethodRule("Mintegral", "Lcom/mbridge/msdk/out/MBInterstitialHandler;", "show", AdCategory.INTERSTITIAL),
        MethodRule("Mintegral", "Lcom/mbridge/msdk/out/MBBannerView;", "load", AdCategory.BANNER),

        // Yandex Mobile Ads
        MethodRule("Yandex Mobile Ads", "Lcom/yandex/mobile/ads/common/MobileAds;", "initialize", AdCategory.SDK_INIT),
        MethodRule("Yandex Mobile Ads", "Lcom/yandex/mobile/ads/banner/BannerAdView;", "loadAd", AdCategory.BANNER),
        MethodRule("Yandex Mobile Ads", "Lcom/yandex/mobile/ads/interstitial/InterstitialAdLoader;", "loadAd", AdCategory.INTERSTITIAL),
        MethodRule("Yandex Mobile Ads", "Lcom/yandex/mobile/ads/appopenad/AppOpenAdLoader;", "loadAd", AdCategory.APP_OPEN),
        MethodRule("Yandex Mobile Ads", "Lcom/yandex/mobile/ads/nativeads/NativeAdLoader;", "loadAd", AdCategory.NATIVE),
    )

    private val RULES_BY_KEY: Map<String, MethodRule> = AD_METHOD_RULES.associateBy {
        "${it.definingClass}->${it.methodName}"
    }

    internal val AD_LAYOUT_VIEW_TAGS = setOf(
        "com.google.android.gms.ads.AdView",
        "com.google.android.gms.ads.admanager.AdManagerAdView",
        "com.google.android.gms.ads.doubleclick.PublisherAdView",
        "com.google.android.gms.ads.nativead.NativeAdView",
        "com.google.android.gms.ads.formats.UnifiedNativeAdView",
        "com.facebook.ads.AdView",
        "com.facebook.ads.NativeAdLayout",
        "com.applovin.adview.AppLovinAdView",
        "com.applovin.mediation.ads.MaxAdView",
        "com.unity3d.services.banners.BannerView",
        "com.ironsource.mediationsdk.IronSourceBannerLayout",
        "com.mbridge.msdk.out.MBBannerView",
        "com.vungle.ads.VungleBannerView",
        "com.chartboost.sdk.view.CBBanner",
        "com.inmobi.ads.InMobiBanner",
        "com.yandex.mobile.ads.banner.BannerAdView",
        "com.startapp.sdk.ads.banner.Banner",
    )

    internal val AD_MANIFEST_COMPONENTS = mapOf(
        "com.google.android.gms.ads.AdActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.google.android.gms.ads.OutOfContextTestingActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.google.android.gms.ads.NotificationHandlerActivity" to AdCategory.NOTIFICATION_AD,
        "com.google.android.gms.ads.AdService" to AdCategory.MANIFEST_COMPONENT,
        "com.facebook.ads.AudienceNetworkActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.applovin.adview.AppLovinFullscreenActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.applovin.adview.AppLovinInterstitialActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.unity3d.services.ads.adunit.AdUnitActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.ironsource.sdk.controller.ControllerActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.ironsource.sdk.controller.InterstitialActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.vungle.ads.internal.ui.VungleActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.inmobi.ads.rendering.InMobiAdActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.chartboost.sdk.view.CBImpressionActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.startapp.sdk.ads.interstitials.OverlayActivity" to AdCategory.MANIFEST_COMPONENT,
        "com.yandex.mobile.ads.common.AdActivity" to AdCategory.MANIFEST_COMPONENT,
    )

    internal val AD_MANIFEST_META_DISABLED = mapOf(
        "com.google.android.gms.ads.DELAY_APP_MEASUREMENT_INIT" to "true",
        "com.google.android.gms.ads.flag.OPTIMIZE_INITIALIZATION" to "false",
        "com.google.android.gms.ads.flag.OPTIMIZE_AD_LOADING" to "false",
        "google_analytics_adid_collection_enabled" to "false",
        "google_analytics_ssaid_collection_enabled" to "false",
    )

    internal val AD_PERMISSIONS = setOf(
        "com.google.android.gms.permission.AD_ID",
        "android.permission.ACCESS_ADSERVICES_AD_ID",
        "android.permission.ACCESS_ADSERVICES_ATTRIBUTION",
        "android.permission.ACCESS_ADSERVICES_TOPICS",
    )

    internal val AD_BOOL_KEYS = setOf(
        "ads_enabled",
        "show_ads",
        "enable_ads",
        "ad_enabled",
        "banner_ads_enabled",
        "interstitial_ads_enabled",
        "native_ads_enabled",
        "app_open_ads_enabled",
        "startup_ads_enabled",
        "promo_ads_enabled",
    )

    private val AD_WEBVIEW_HOSTS = listOf(
        "pagead2.googlesyndication.com",
        "googleads.g.doubleclick.net",
        "pubads.g.doubleclick.net",
        "ad.doubleclick.net",
        "tpc.googlesyndication.com",
        "adservice.google.com",
        "ads.inmobi.com",
        "ads.mopub.com",
    )

    private val SERVER_PROMO_MARKERS = setOf(
        "is_sponsored",
        "sponsored_content",
        "native_ad_unit",
        "promotional_card",
        "promoted_content",
    )

    private val SDK_INTERNAL_PREFIXES = listOf(
        "Lcom/google/android/gms/ads/",
        "Lcom/google/android/gms/internal/ads/",
        "Lcom/facebook/ads/",
        "Lcom/applovin/",
        "Lcom/unity3d/ads/",
        "Lcom/unity3d/services/banners/",
        "Lcom/ironsource/",
        "Lcom/vungle/ads/",
        "Lcom/bytedance/sdk/openadsdk/",
        "Lcom/inmobi/",
        "Lcom/chartboost/sdk/",
        "Lcom/startapp/sdk/",
        "Lcom/mbridge/msdk/",
        "Lcom/yandex/mobile/ads/",
    )

    fun analyze(config: AdsConfig): AdsAnalysisReport {
        val packageName = runCatching { packageMetadata.packageName }.getOrDefault("unknown")
        val detectedSdks = LinkedHashSet<String>()
        val editTargets = ArrayList<AdEditTarget>()
        val findings = ArrayList<AdFinding>()
        var scannedClasses = 0
        var skippedFramework = 0
        var promoMarkerCount = 0
        var malformedPayloadMethods = 0
        var sanitizablePayloadMethods = 0
        val invalidWidthHistogram = LinkedHashMap<Int, Int>()

        // 1. Scan multidex classes for ad SDK calls, ad WebView URLs, and server-side markers.
        classDefForEach { classDef ->
            val type = classDef.type
            if (FRAMEWORK_PREFIXES.any { type.startsWith(it) }) {
                skippedFramework++
                return@classDefForEach
            }
            scannedClasses++

            // Detect presence of known ad SDK packages even if caller uses reflection/mediation.
            detectSdkFromClassType(type)?.let { detectedSdks.add(it) }

            // Avoid mutating the SDK's own internal implementation methods (call-site edits are safer).
            val isSdkInternal = SDK_INTERNAL_PREFIXES.any { type.startsWith(it) }

            for (method in classDef.methods) {
                val impl = runCatching { method.implementation }.getOrNull() ?: continue
                val insns = runCatching { impl.instructions.toList() }.getOrElse { continue }
                val methodSig = buildSignature(method)

                // Inspect malformed ARRAY_PAYLOAD (anti-dexlib2 obfuscation such as elementWidth=13).
                // Still scan the method so we find real ad calls; sanitize unreachable payloads only at patch time.
                val payloadScan = MalformedPayloadSanitizer.inspect(insns)
                if (payloadScan.hasMalformed) {
                    malformedPayloadMethods++
                    for (w in payloadScan.invalidWidths) {
                        invalidWidthHistogram[w] = (invalidWidthHistogram[w] ?: 0) + 1
                    }
                    if (!payloadScan.canSanitizeDeadOnly) {
                        // Reachable malformed payload: never modify this method.
                        continue
                    }
                    sanitizablePayloadMethods++
                }
                val needsSanitize = payloadScan.hasMalformed && payloadScan.canSanitizeDeadOnly

                var lastStringReg = -1
                var lastStringVal: String? = null

                for (i in insns.indices) {
                    val insn = insns[i]

                    // Track literal strings for ad WebView detection and server promo markers.
                    if (insn.opcode == Opcode.CONST_STRING || insn.opcode == Opcode.CONST_STRING_JUMBO) {
                        val ref = (insn as? ReferenceInstruction)?.reference as? StringReference
                        val reg = (insn as? OneRegisterInstruction)?.registerA ?: -1
                        if (ref != null) {
                            val s = ref.string
                            lastStringReg = reg
                            lastStringVal = s
                            if (promoMarkerCount < 20 && !isSdkInternal) {
                                val lower = s.lowercase()
                                val marker = SERVER_PROMO_MARKERS.firstOrNull { lower.contains(it) }
                                if (marker != null) {
                                    promoMarkerCount++
                                    findings.add(
                                        AdFinding(
                                            category = AdCategory.PROMO_MARKER,
                                            status = AdHandlingStatus.UNSUPPORTED,
                                            sdkName = "Server / App Feed",
                                            location = "$type->${method.name}@$i",
                                            detail = "Marker \"$marker\" detected; server-driven feed ads cannot be safely stripped blindly.",
                                        )
                                    )
                                }
                            }
                        }
                        continue
                    }

                    if (!isInvokeOpcode(insn.opcode)) continue
                    val mr = (insn as? ReferenceInstruction)?.reference as? MethodReference ?: continue

                    // 1a. Strict ad-only WebView.loadUrl detection.
                    if (config.blockAdWebViewUrls &&
                        !isSdkInternal &&
                        mr.definingClass == "Landroid/webkit/WebView;" &&
                        (mr.name == "loadUrl" || mr.name == "loadDataWithBaseURL") &&
                        insn is Instruction35c &&
                        insn.registerCount >= 2 &&
                        insn.registerD == lastStringReg &&
                        lastStringVal != null &&
                        isAdOnlyUrl(lastStringVal)
                    ) {
                        val mrIdx = findMoveResultIndex(insns, i)
                        editTargets.add(
                            AdEditTarget(
                                classType = type,
                                methodSignature = methodSig,
                                instructionIndex = i,
                                category = AdCategory.WEBVIEW_AD,
                                sdkName = "Ad WebView",
                                detail = "WebView.${mr.name}(\"${lastStringVal.take(80)}\")",
                                kind = AdEditKind.NopInvoke(moveResultIndex = mrIdx, returnDescriptor = mr.returnType),
                                requiresDeadPayloadSanitize = needsSanitize,
                            )
                        )
                        findings.add(
                            AdFinding(
                                category = AdCategory.WEBVIEW_AD,
                                status = AdHandlingStatus.SAFE_SUPPRESS,
                                sdkName = "Ad WebView",
                                location = "$type->${method.name}@$i",
                                detail = "Blocked ad-only WebView URL: ${lastStringVal.take(80)}",
                            )
                        )
                        continue
                    }

                    // 1b. Known ad SDK init / load / show call sites.
                    if (!config.blockAdSdks || isSdkInternal) continue
                    val rule = RULES_BY_KEY["${mr.definingClass}->${mr.name}"] ?: continue
                    detectedSdks.add(rule.sdkName)

                    val ret = mr.returnType
                    if (!isSafeToNopReturnType(ret)) {
                        findings.add(
                            AdFinding(
                                category = rule.category,
                                status = AdHandlingStatus.PARTIAL,
                                sdkName = rule.sdkName,
                                location = "$type->${method.name}@$i",
                                detail = "Skipped non-void return ($ret) on ${mr.definingClass}->${mr.name} to prevent null/type errors.",
                            )
                        )
                        continue
                    }

                    if (rule.isRewarded && !config.suppressRewardedAds) {
                        findings.add(
                            AdFinding(
                                category = rule.category,
                                status = AdHandlingStatus.OPTIONAL,
                                sdkName = rule.sdkName,
                                location = "$type->${method.name}@$i",
                                detail = "Rewarded ad preserved (enable suppressRewardedAds option to block).",
                            )
                        )
                        continue
                    }

                    val moveResultIdx = findMoveResultIndex(insns, i)
                    editTargets.add(
                        AdEditTarget(
                            classType = type,
                            methodSignature = methodSig,
                            instructionIndex = i,
                            category = rule.category,
                            sdkName = rule.sdkName,
                            detail = "${mr.definingClass}->${mr.name}($ret)",
                            kind = AdEditKind.NopInvoke(moveResultIndex = moveResultIdx, returnDescriptor = ret),
                            requiresDeadPayloadSanitize = needsSanitize,
                        )
                    )
                    findings.add(
                        AdFinding(
                            category = rule.category,
                            status = AdHandlingStatus.SAFE_SUPPRESS,
                            sdkName = rule.sdkName,
                            location = "$type->${method.name}@$i",
                            detail = "Neutralize ${rule.sdkName} call: ${mr.name}",
                        )
                    )
                }
            }
        }

        // 2. Scan AndroidManifest.xml for ad-only components, meta-data, and permissions.
        val manifestTargets = ArrayList<ManifestAdTarget>()
        if (config.disableAdComponents || config.removeAdIdPermission) {
            runCatching {
                resourceXmlOrNull("AndroidManifest.xml")?.use { manifest ->
                    val root = manifest.root
                    if (config.removeAdIdPermission) {
                        for (perm in root.children("uses-permission")) {
                            val name = perm.attribute("android:name") ?: continue
                            if (name in AD_PERMISSIONS) {
                                manifestTargets.add(
                                    ManifestAdTarget("uses-permission", name, AdCategory.MANIFEST_PERMISSION, "remove")
                                )
                                findings.add(
                                    AdFinding(
                                        category = AdCategory.MANIFEST_PERMISSION,
                                        status = AdHandlingStatus.SAFE_SUPPRESS,
                                        sdkName = "Advertising ID",
                                        location = "AndroidManifest.xml",
                                        detail = "Remove permission $name",
                                    )
                                )
                            }
                        }
                    }

                    if (config.disableAdComponents) {
                        val app = root.children("application").firstOrNull()
                        if (app != null) {
                            for (tag in listOf("activity", "service", "receiver")) {
                                for (comp in app.children(tag)) {
                                    val name = comp.attribute("android:name") ?: continue
                                    val cat = AD_MANIFEST_COMPONENTS[name] ?: continue
                                    manifestTargets.add(
                                        ManifestAdTarget(tag, name, cat, "disable")
                                    )
                                    findings.add(
                                        AdFinding(
                                            category = cat,
                                            status = AdHandlingStatus.SAFE_SUPPRESS,
                                            sdkName = "Manifest Component",
                                            location = "AndroidManifest.xml <$tag>",
                                            detail = "Set android:enabled=\"false\" on $name",
                                        )
                                    )
                                }
                            }
                            for (meta in app.children("meta-data")) {
                                val name = meta.attribute("android:name") ?: continue
                                val targetVal = AD_MANIFEST_META_DISABLED[name] ?: continue
                                manifestTargets.add(
                                    ManifestAdTarget("meta-data", name, AdCategory.MANIFEST_META, targetVal)
                                )
                                findings.add(
                                    AdFinding(
                                        category = AdCategory.MANIFEST_META,
                                        status = AdHandlingStatus.SAFE_SUPPRESS,
                                        sdkName = "Ad Meta-data",
                                        location = "AndroidManifest.xml <meta-data>",
                                        detail = "Set $name = $targetVal",
                                    )
                                )
                            }
                        }
                    }
                }
            }
        }

        // 3. Scan res/layout*/*.xml (binary AXML via ResourceXml) for known ad container views.
        val layoutTargets = ArrayList<LayoutAdTarget>()
        if (config.collapseAdLayouts) {
            val resDir = runCatching { resourceFile("res") }.getOrNull()
            if (resDir != null && resDir.exists() && resDir.isDirectory) {
                for (sub in resDir.listFiles().orEmpty()) {
                    if (!sub.isDirectory || !sub.name.startsWith("layout")) continue
                    for (xml in sub.listFiles().orEmpty()) {
                        if (!xml.isFile || !xml.name.endsWith(".xml")) continue
                        val rel = "res/${sub.name}/${xml.name}"
                        val matched = scanLayoutForAdTags(rel)
                        if (matched.isNotEmpty()) {
                            layoutTargets.add(LayoutAdTarget(rel, matched))
                            findings.add(
                                AdFinding(
                                    category = AdCategory.LAYOUT_CONTAINER,
                                    status = AdHandlingStatus.SAFE_SUPPRESS,
                                    sdkName = "XML Layout",
                                    location = rel,
                                    detail = "Collapse ${matched.joinToString(", ")} to 0dp / gone (ID preserved)",
                                )
                            )
                        }
                    }
                }
            }
        }

        // 4. Scan res/values/bools.xml for explicit ad-only feature flags.
        val boolConfigKeys = ArrayList<String>()
        if (config.disableAdComponents) {
            runCatching {
                resourceXmlOrNull("res/values/bools.xml")?.use { doc ->
                    for (el in doc.root.elements("bool")) {
                        val name = el.attribute("name") ?: continue
                        if (name.lowercase() in AD_BOOL_KEYS && el.text.trim().equals("true", ignoreCase = true)) {
                            boolConfigKeys.add(name)
                            findings.add(
                                AdFinding(
                                    category = AdCategory.CONFIG_BOOL,
                                    status = AdHandlingStatus.SAFE_SUPPRESS,
                                    sdkName = "App Resource Config",
                                    location = "res/values/bools.xml",
                                    detail = "Set bool '$name' from true to false",
                                )
                            )
                        }
                    }
                }
            }
        }

        if (malformedPayloadMethods > 0) {
            findings.add(
                AdFinding(
                    category = AdCategory.SDK_INIT,
                    status = AdHandlingStatus.PARTIAL,
                    sdkName = "Obfuscated DEX Payload",
                    location = "classes*.dex",
                    detail = "$malformedPayloadMethods method(s) contain malformed ArrayPayload (widths=$invalidWidthHistogram); $sanitizablePayloadMethods have unreachable dead payloads safe to NOP-pad when patched.",
                )
            )
        }

        return AdsAnalysisReport(
            packageName = packageName,
            scannedClasses = scannedClasses,
            skippedFrameworkClasses = skippedFramework,
            detectedSdks = detectedSdks,
            editTargets = editTargets,
            layoutTargets = layoutTargets,
            manifestTargets = manifestTargets,
            boolConfigKeys = boolConfigKeys,
            findings = findings,
        )
    }

    internal fun buildSignature(method: Method): String {
        val params = method.parameterTypes.joinToString("") { it.toString() }
        return "${method.name}($params)${method.returnType}"
    }

    private fun scanLayoutForAdTags(relativePath: String): List<String> {
        val found = LinkedHashSet<String>()
        runCatching {
            resourceXmlOrNull(relativePath)?.use { doc ->
                for (el in doc.elements()) {
                    if (el.tag in AD_LAYOUT_VIEW_TAGS) {
                        found.add(el.tag)
                    }
                }
            }
        }
        return found.toList()
    }

    private fun detectSdkFromClassType(type: String): String? = when {
        type.startsWith("Lcom/google/android/gms/ads/") -> "Google AdMob"
        type.startsWith("Lcom/facebook/ads/") -> "Meta Audience Network"
        type.startsWith("Lcom/applovin/") -> "AppLovin MAX"
        type.startsWith("Lcom/unity3d/ads/") || type.startsWith("Lcom/unity3d/services/banners/") -> "Unity Ads"
        type.startsWith("Lcom/ironsource/mediationsdk/") || type.startsWith("Lcom/unity3d/mediation/") -> "ironSource / LevelPlay"
        type.startsWith("Lcom/vungle/ads/") -> "Vungle / Liftoff"
        type.startsWith("Lcom/bytedance/sdk/openadsdk/") -> "Pangle"
        type.startsWith("Lcom/inmobi/ads/") -> "InMobi"
        type.startsWith("Lcom/chartboost/sdk/") -> "Chartboost"
        type.startsWith("Lcom/startapp/sdk/") -> "Start.io / StartApp"
        type.startsWith("Lcom/mbridge/msdk/") -> "Mintegral"
        type.startsWith("Lcom/yandex/mobile/ads/") -> "Yandex Mobile Ads"
        else -> null
    }

    private fun isAdOnlyUrl(url: String): Boolean {
        val lower = url.lowercase()
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) return false
        return AD_WEBVIEW_HOSTS.any { lower.contains("://$it") || lower.contains(".$it") }
    }

    private fun isInvokeOpcode(op: Opcode): Boolean =
        op == Opcode.INVOKE_VIRTUAL ||
            op == Opcode.INVOKE_VIRTUAL_RANGE ||
            op == Opcode.INVOKE_STATIC ||
            op == Opcode.INVOKE_STATIC_RANGE ||
            op == Opcode.INVOKE_INTERFACE ||
            op == Opcode.INVOKE_INTERFACE_RANGE

    private fun isSafeToNopReturnType(ret: String): Boolean =
        ret == "V" || ret == "Z" || ret == "I" || ret == "B" || ret == "S" || ret == "C" || ret == "F"

    private fun findMoveResultIndex(insns: List<Instruction>, invokeIdx: Int): Int? {
        val next = invokeIdx + 1
        if (next >= insns.size) return null
        return if (insns[next].opcode == Opcode.MOVE_RESULT) next else null
    }

    internal fun collectMatchingElements(root: XmlElement, tags: Set<String>, out: MutableList<XmlElement>) {
        for (el in root.elements()) {
            if (el.tag in tags) out.add(el)
        }
    }
}
