package app.morphe.patches.all.misc.screenshot

import app.morphe.patcher.patch.resourceXml
import app.morphe.patcher.xml.XmlElement
import java.util.logging.Logger

/**
 * Formats pre-patch and post-patch reports for the Universal Screenshot & Screen
 * Recording Bypasser and optionally writes summary metadata into AndroidManifest.xml.
 */
object ScreenshotReportWriter {
    fun logPrePatchReport(report: ScreenshotAnalysisReport, config: ScreenshotBypassConfig, logger: Logger) {
        val sb = StringBuilder()
        sb.appendLine("================================================================")
        sb.appendLine(" Screenshot & Screen Recording Bypasser — Pre-Patch Report")
        sb.appendLine("================================================================")
        sb.appendLine(" Target package              : ${report.packageName}")
        sb.appendLine(" Screenshot bypass           : ${config.enableScreenshotBypass}")
        sb.appendLine(" Screen recording bypass     : ${config.enableScreenRecordingBypass}")
        sb.appendLine(" Deep analysis               : ${config.deepAnalysis}")
        sb.appendLine(" Preserve unrelated flags    : ${config.preserveAppFunctionality}")
        sb.appendLine(" Scanned classes             : ${report.scannedClasses} (skipped ${report.skippedFrameworkClasses} framework)")
        sb.appendLine("----------------------------------------------------------------")
        sb.appendLine(" Summary:")
        sb.appendLine("   • Client-side bypassable  : ${report.bypassableCount}")
        sb.appendLine("   • Partial / informational : ${report.partialCount}")
        sb.appendLine("   • Not bypassable (DRM/HW) : ${report.notBypassableCount}")
        sb.appendLine("   • Planned bytecode edits  : ${report.editTargets.size}")
        sb.appendLine("   • Lifecycle/Dialog classes: ${report.lifecycleClassesWithFlags.size}")

        if (report.findings.isEmpty()) {
            sb.appendLine()
            sb.appendLine(" No screenshot or screen-recording restrictions were detected.")
        } else {
            sb.appendLine()
            sb.appendLine(" Breakdown by category:")
            report.findings.groupBy { it.category }.forEach { (cat, list) ->
                sb.appendLine("   - ${cat.label}: ${list.size} [${list.first().status.label}]")
            }

            val sample = report.findings.filter { it.status == BypassStatus.BYPASSABLE }.take(15)
            if (sample.isNotEmpty()) {
                sb.appendLine()
                sb.appendLine(" Sample targeted locations:")
                for (f in sample) {
                    sb.appendLine("   * ${f.classType}->${f.methodName}@${f.instructionIndex}: ${f.detail} => ${f.proposedAction}")
                }
            }

            val drm = report.findings.filter { it.status == BypassStatus.NOT_BYPASSABLE }.take(10)
            if (drm.isNotEmpty()) {
                sb.appendLine()
                sb.appendLine(" Limitations (HARDWARE / DRM — cannot bypass via FLAG_SECURE removal):")
                for (f in drm) {
                    sb.appendLine("   ! ${f.classType}->${f.methodName}: ${f.detail}")
                }
            }
        }
        sb.appendLine("================================================================")
        logger.info(sb.toString())
    }

    fun logPostPatchReport(report: ScreenshotAnalysisReport, result: ScreenshotPatchResult, logger: Logger) {
        val sb = StringBuilder()
        sb.appendLine("================================================================")
        sb.appendLine(" Screenshot & Screen Recording Bypasser — Patching Results")
        sb.appendLine("================================================================")
        sb.appendLine(" Modified DEX classes              : ${result.modifiedClasses}")
        sb.appendLine(" Total restrictions patched        : ${result.totalPatched}")
        sb.appendLine("   • Window.setFlags()             : ${result.windowSetFlagsPatched}")
        sb.appendLine("   • Window.addFlags()             : ${result.windowAddFlagsPatched}")
        sb.appendLine("   • LayoutParams.flags writes     : ${result.layoutParamsPatched}")
        sb.appendLine("   • SurfaceView.setSecure()       : ${result.surfaceViewPatched}")
        sb.appendLine("   • Recents screenshot enabled    : ${result.recentsScreenshotPatched}")
        sb.appendLine("   • ScreenCaptureCallback (API34) : ${result.captureCallbacksNeutralized}")
        sb.appendLine("   • ScreenRecordingCb (API35)     : ${result.recordingCallbacksNeutralized}")
        sb.appendLine(" Verified edits                    : ${result.verifiedEdits}")
        sb.appendLine(" Verification failures             : ${result.failedVerifications}")
        sb.appendLine(" Skipped targets                   : ${result.skippedTargets}")
        if (report.notBypassableCount > 0) {
            sb.appendLine()
            sb.appendLine(" WARNING: ${report.notBypassableCount} hardware/DRM surface signal(s) detected.")
            sb.appendLine(" Widevine L1 / protected DRM video buffers still render black when captured.")
        }
        sb.appendLine("================================================================")
        logger.info(sb.toString())
    }

    fun writeManifestAuditMetadata(
        report: ScreenshotAnalysisReport,
        result: ScreenshotPatchResult,
        logger: Logger,
    ) {
        runCatching {
            resourceXml("AndroidManifest.xml").use { manifest ->
                val app = manifest.root.elements("application").firstOrNull() ?: return@use
                setOrAppendMetaData(app, "morphe.screenshot_bypass.patched", result.totalPatched.toString())
                setOrAppendMetaData(app, "morphe.screenshot_bypass.verified", result.verifiedEdits.toString())
                setOrAppendMetaData(app, "morphe.screenshot_bypass.classes", result.modifiedClasses.toString())
                setOrAppendMetaData(app, "morphe.screenshot_bypass.drm_warnings", report.notBypassableCount.toString())
            }
        }.onFailure { err ->
            logger.warning("Could not write screenshot bypass audit metadata to AndroidManifest.xml: ${err.message}")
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
