package app.morphe.patches.all.misc.orientation

import java.util.logging.Logger

/**
 * Formats structured pre-patch and post-patch reports for Screen Orientation Controller.
 */
object OrientationReportWriter {
    fun logReport(
        report: OrientationAnalysisReport,
        result: OrientationPatchResult,
        config: OrientationConfig,
        logger: Logger,
    ) {
        val sb = StringBuilder()
        sb.appendLine("================================================================")
        sb.appendLine(" Screen Orientation Controller — Summary Report")
        sb.appendLine("================================================================")
        sb.appendLine(" Target package              : ${report.packageName.ifEmpty { "unknown" }}")
        sb.appendLine(" APK minSdk / targetSdk      : ${report.minSdkVersion ?: "?"} / ${report.targetSdkVersion ?: "?"}")
        sb.appendLine(" Selected orientation        : ${report.spec.displayName} (${report.spec.manifestValue})")
        sb.appendLine(" Apply to all activities     : ${config.applyToAllActivities}")
        sb.appendLine(" Include activity-alias      : ${config.includeActivityAliases}")
        sb.appendLine(" Only replace existing       : ${config.onlyReplaceExisting}")
        sb.appendLine(" Skip translucent on fixed   : ${config.skipTranslucentForFixed}")
        sb.appendLine(" In-memory backup entries    : ${report.backupCount}")
        sb.appendLine(" Runtime setRequestedOrient. : ${report.runtimeSetRequestedCount}")

        if (report.manifestError != null) {
            sb.appendLine("----------------------------------------------------------------")
            sb.appendLine(" ERROR: ${report.manifestError}")
            sb.appendLine("================================================================")
            logger.warning(sb.toString())
            return
        }

        sb.appendLine("----------------------------------------------------------------")
        sb.appendLine(" Discovered activities       : ${report.snapshots.size}")
        sb.appendLine("   • Replaced existing       : ${result.replacedCount}")
        sb.appendLine("   • Added missing           : ${result.addedCount}")
        sb.appendLine("   • Unchanged (already set) : ${result.unchangedCount}")
        sb.appendLine("   • Preserved               : ${result.preservedCount}")
        sb.appendLine("   • Skipped (translucent)   : ${result.skippedTranslucentCount}")
        sb.appendLine(" Verification:")
        sb.appendLine("   • Verified activities     : ${result.verifiedCount}")
        sb.appendLine("   • Verification failures   : ${result.verificationFailures}")
        sb.appendLine("   • Duplicate attributes    : ${result.duplicateAttributesDetected}")
        if (result.rolledBack) {
            sb.appendLine("   • Rollback executed       : true")
        }

        val sample = report.decisions.take(20)
        if (sample.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine(" Activity changes (showing ${sample.size}/${report.decisions.size}):")
            for (d in sample) {
                val before = d.snapshot.originalOrientation ?: "(unset)"
                val after = d.newOrientation ?: "(unset)"
                sb.appendLine("   - [${d.snapshot.tag}] ${d.snapshot.name}: $before -> $after [${d.action.label}]")
            }
        }

        if (report.warnings.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine(" Warnings & Compatibility Notes:")
            for (w in report.warnings) {
                sb.appendLine("   ! $w")
            }
        }
        sb.appendLine("================================================================")
        logger.info(sb.toString())
    }
}
