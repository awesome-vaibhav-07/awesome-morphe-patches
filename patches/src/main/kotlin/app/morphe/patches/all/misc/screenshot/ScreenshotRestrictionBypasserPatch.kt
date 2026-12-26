package app.morphe.patches.all.misc.screenshot

import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.patch
import java.util.logging.Logger

@Suppress("unused")
val screenshotRestrictionBypasserPatch = patch(
    name = "Universal Screenshot & Screen Recording Bypasser",
    description = "Analyses multidex APKs for FLAG_SECURE, LayoutParams.flags, SurfaceView.setSecure, recents screenshot locks, and API 34/35 capture/recording callbacks, applying targeted, verified bytecode edits while reporting hardware/DRM limitations honestly.",
    default = false,
) {
    category("Region & Privacy")

    val enableScreenshotOption = booleanOption(
        key = "enableScreenshotBypass",
        default = true,
        title = "Enable Screenshot Bypass",
        description = "Removes FLAG_SECURE from Window/LayoutParams/SurfaceView, enables recents screenshots (API 33+), and neutralizes Activity.registerScreenCaptureCallback (API 34+).",
        required = false,
    )

    val enableRecordingOption = booleanOption(
        key = "enableScreenRecordingBypass",
        default = true,
        title = "Enable Screen Recording Bypass",
        description = "Removes secure window/surface flags and neutralizes WindowManager.addScreenRecordingCallback (API 35+).",
        required = false,
    )

    val autoDetectOption = booleanOption(
        key = "autoDetectRestrictions",
        default = true,
        title = "Automatically Detect Restrictions",
        description = "Runs static multidex analysis before modifying any bytecode so only detected restriction sites are patched.",
        required = false,
    )

    val deepAnalysisOption = booleanOption(
        key = "deepAnalysis",
        default = true,
        title = "Deep Application Analysis",
        description = "Uses extended literal backtracking, scans lifecycle/dialog classes for dynamic flag writes, and reports ContentObserver/FileObserver screenshot listeners.",
        required = false,
    )

    val preserveFunctionalityOption = booleanOption(
        key = "preserveAppFunctionality",
        default = true,
        title = "Preserve Original Application Functionality",
        description = "Recommended. Never modifies unrelated window flags, leaves explicit FLAG_SECURE clears intact, and only strips bit 0x2000 when FLAG_SECURE is relevant.",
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
        val logger = Logger.getLogger("ScreenshotBypasser")
        val config = ScreenshotBypassConfig(
            enableScreenshotBypass = enableScreenshotOption.value != false,
            enableScreenRecordingBypass = enableRecordingOption.value != false,
            autoDetectRestrictions = autoDetectOption.value != false,
            deepAnalysis = deepAnalysisOption.value != false,
            preserveAppFunctionality = preserveFunctionalityOption.value != false,
            generateDetailedReport = detailedReportOption.value != false,
        )

        if (!config.enableScreenshotBypass && !config.enableScreenRecordingBypass) {
            logger.info("Both screenshot and screen-recording bypass options are disabled; skipping.")
            return@execute
        }

        val report = ScreenshotAnalyzer.analyze(config)
        if (config.generateDetailedReport) {
            ScreenshotReportWriter.logPrePatchReport(report, config, logger)
        }

        val result = if (config.autoDetectRestrictions) {
            ScreenshotBytecodePatcher.apply(report, logger)
        } else {
            logger.info("Automatic detection disabled; no bytecode modifications applied.")
            ScreenshotPatchResult()
        }

        if (config.generateDetailedReport) {
            ScreenshotReportWriter.logPostPatchReport(report, result, logger)
            ScreenshotReportWriter.writeManifestAuditMetadata(report, result, logger)
        }
    }
}
