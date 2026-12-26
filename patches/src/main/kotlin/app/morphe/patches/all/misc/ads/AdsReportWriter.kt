package app.morphe.patches.all.misc.ads

import app.morphe.patcher.patch.resourceXmlOrNull
import app.morphe.patcher.xml.XmlElement
import java.util.logging.Logger

/**
 * Formats pre-patch and post-patch reports for the Ads Removal patch and
 * optionally writes summary audit metadata into AndroidManifest.xml.
 */
object AdsReportWriter {
    fun logPrePatchReport(report: AdsAnalysisReport, config: AdsConfig, logger: Logger) {
        val sb = StringBuilder()
        sb.appendLine("================================================================")
        sb.appendLine(" Ads Removal — Pre-Patch Analysis Report")
        sb.appendLine("================================================================")
        sb.appendLine(" Target package          : ${report.packageName}")
        sb.appendLine(" Block ad SDK calls      : ${config.blockAdSdks}")
        sb.appendLine(" Suppress rewarded ads   : ${config.suppressRewardedAds}")
        sb.appendLine(" Collapse ad layouts     : ${config.collapseAdLayouts}")
        sb.appendLine(" Disable ad components   : ${config.disableAdComponents}")
        sb.appendLine(" Block ad WebView URLs   : ${config.blockAdWebViewUrls}")
        sb.appendLine(" Remove AD_ID permission : ${config.removeAdIdPermission}")
        sb.appendLine(" Scanned classes         : ${report.scannedClasses} (skipped ${report.skippedFrameworkClasses} framework)")
        sb.appendLine(" Detected ad SDKs        : ${if (report.detectedSdks.isEmpty()) "None" else report.detectedSdks.joinToString(", ")}")
        sb.appendLine("----------------------------------------------------------------")
        sb.appendLine(" Planned modifications:")
        sb.appendLine("   • Suppressible findings : ${report.suppressibleCount}")
        sb.appendLine("   • Bytecode call edits   : ${report.editTargets.size}")
        sb.appendLine("   • Layout XML files      : ${report.layoutTargets.size}")
        sb.appendLine("   • Manifest entries      : ${report.manifestTargets.size}")
        sb.appendLine("   • Bool resource flags   : ${report.boolConfigKeys.size}")
        sb.appendLine("   • Partial/informational : ${report.partialCount}")
        sb.appendLine("   • Server-side/unsupp.   : ${report.unsupportedCount}")

        val grouped = report.findings.groupBy { it.category }
        if (grouped.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine(" Breakdown by category:")
            for ((cat, list) in grouped) {
                sb.appendLine("   - ${cat.label}: ${list.size} [${list.first().status.label}]")
            }
        }
        val payloadNote = report.findings.firstOrNull { it.sdkName == "Obfuscated DEX Payload" }
        if (payloadNote != null) {
            sb.appendLine()
            sb.appendLine(" Obfuscation note: ${payloadNote.detail}")
        }
        sb.appendLine("================================================================")
        logger.info(sb.toString())
    }

    fun logPostPatchReport(report: AdsAnalysisReport, result: AdsPatchResult, logger: Logger) {
        val sb = StringBuilder()
        sb.appendLine("================================================================")
        sb.appendLine(" Ads Removal — Patching Results")
        sb.appendLine("================================================================")
        sb.appendLine(" Modified DEX classes        : ${result.modifiedClasses}")
        sb.appendLine(" Bytecode calls neutralized  : ${result.totalBytecodePatched}")
        sb.appendLine("   • SDK init calls          : ${result.sdkInitsNeutralized}")
        sb.appendLine("   • Banner loads            : ${result.bannersNeutralized}")
        sb.appendLine("   • Interstitial load/show  : ${result.interstitialsNeutralized}")
        sb.appendLine("   • App-open load/show      : ${result.appOpenNeutralized}")
        sb.appendLine("   • Native ad loads         : ${result.nativeNeutralized}")
        sb.appendLine("   • Rewarded load/show      : ${result.rewardedNeutralized}")
        sb.appendLine("   • Ad WebView loadUrl      : ${result.webViewAdsNeutralized}")
        sb.appendLine(" Resource / Manifest edits   : ${result.totalResourcePatched}")
        sb.appendLine("   • Layout views collapsed  : ${result.layoutsCollapsed}")
        sb.appendLine("   • Manifest comps disabled : ${result.manifestComponentsDisabled}")
        sb.appendLine("   • Manifest meta updated   : ${result.manifestMetaUpdated}")
        sb.appendLine("   • AD_ID perms removed     : ${result.permissionsRemoved}")
        sb.appendLine("   • Bool flags set false    : ${result.boolFlagsDisabled}")
        sb.appendLine(" Verified edits              : ${result.verifiedEdits}")
        sb.appendLine(" Verification failures       : ${result.failedVerifications}")
        sb.appendLine(" Skipped targets             : ${result.skippedTargets}")
        if (report.unsupportedCount > 0) {
            sb.appendLine()
            sb.appendLine(" NOTE: ${report.unsupportedCount} server-side / sponsored-feed marker(s) were reported only")
            sb.appendLine(" to avoid breaking unrelated app feeds, networking, or playback.")
        }
        sb.appendLine("================================================================")
        logger.info(sb.toString())
    }

    fun writeManifestAuditMetadata(result: AdsPatchResult, logger: Logger) {
        runCatching {
            resourceXmlOrNull("AndroidManifest.xml")?.use { manifest ->
                val app = manifest.root.elements("application").firstOrNull() ?: return@use
                setOrAppendMetaData(app, "morphe.ads_removal.bytecode_patched", result.totalBytecodePatched.toString())
                setOrAppendMetaData(app, "morphe.ads_removal.resources_patched", result.totalResourcePatched.toString())
                setOrAppendMetaData(app, "morphe.ads_removal.classes", result.modifiedClasses.toString())
                setOrAppendMetaData(app, "morphe.ads_removal.verified", result.verifiedEdits.toString())
            }
        }.onFailure { err ->
            logger.warning("Could not write Ads Removal audit metadata: ${err.message}")
        }
    }

    private fun setOrAppendMetaData(application: XmlElement, name: String, value: String) {
        val existing = application.elements("meta-data").firstOrNull {
            it.attribute("android:name") == name
        }
        if (existing != null) {
            existing.setAttribute("android:value", value)
        } else {
            application.appendChild("meta-data") {
                setAttribute("android:name", name)
                setAttribute("android:value", value)
            }
        }
    }
}
