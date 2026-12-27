package app.morphe.patches.all.misc.orientation

import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.stringOption
import java.util.logging.Logger

@Suppress("unused")
val screenOrientationControllerPatch = patch(
    name = "Screen Orientation Controller",
    description = "Customize Android application screen orientation by modifying AndroidManifest.xml.",
    default = false,
) {
    category("Customization")

    val orientationOption = stringOption(
        key = "screenOrientation",
        default = OrientationCatalog.DEFAULT_VALUE,
        values = OrientationCatalog.OPTION_VALUES,
        title = "Screen orientation",
        description = "Choose any of the 16 official AndroidManifest.xml android:screenOrientation values (default: fullUser).",
        required = true,
        validator = { OrientationCatalog.isValid(it) },
    )

    val applyToAllOption = booleanOption(
        key = "applyToAllActivities",
        default = true,
        title = "Apply to all Activities",
        description = "Applies the selected orientation to every <activity> (and optional <activity-alias>) unless excluded below.",
        required = false,
    )

    val includeAliasesOption = booleanOption(
        key = "includeActivityAliases",
        default = true,
        title = "Include activity-alias declarations",
        description = "Also updates <activity-alias> entries in AndroidManifest.xml.",
        required = false,
    )

    val targetActivitiesOption = stringOption(
        key = "targetActivities",
        default = "",
        title = "Custom target Activities (optional)",
        description = "Comma- or newline-separated Activity names (full name, .RelativeName, or short class name). Used when Apply to all Activities is disabled.",
        required = false,
    )

    val excludedActivitiesOption = stringOption(
        key = "excludedActivities",
        default = "",
        title = "Excluded Activities — preserve original orientation",
        description = "Comma- or newline-separated Activity names whose original android:screenOrientation attribute will be kept unchanged.",
        required = false,
    )

    val onlyReplaceExistingOption = booleanOption(
        key = "onlyReplaceExisting",
        default = false,
        title = "Only replace existing orientation attributes",
        description = "When enabled, modifies only Activities that already declare android:screenOrientation instead of adding it where omitted.",
        required = false,
    )

    val skipTranslucentOption = booleanOption(
        key = "skipTranslucentForFixed",
        default = true,
        title = "Skip translucent/dialog Activities for fixed orientations",
        description = "Recommended safety option. Prevents IllegalStateException crashes on Android 8.0 (API 26) when applying fixed orientations to translucent or dialog-themed Activities.",
        required = false,
    )

    val backupManifestOption = booleanOption(
        key = "backupManifest",
        default = true,
        title = "Backup original manifest state (rollback safety)",
        description = "Snapshots every Activity's original orientation state in memory before editing so changes can be rolled back automatically if an error occurs.",
        required = false,
    )

    val detailedReportOption = booleanOption(
        key = "generateDetailedReport",
        default = true,
        title = "Generate detailed report",
        description = "Logs all analysed Activities, modifications, compatibility warnings, runtime setRequestedOrientation counts, and writes summary audit metadata.",
        required = false,
    )

    execute {
        val logger = Logger.getLogger("ScreenOrientationController")
        val selected = orientationOption.value?.trim().takeUnless { it.isNullOrEmpty() }
            ?: OrientationCatalog.DEFAULT_VALUE

        val config = OrientationConfig(
            selectedOrientation = selected,
            applyToAllActivities = applyToAllOption.value != false,
            includeActivityAliases = includeAliasesOption.value != false,
            targetActivitiesRaw = targetActivitiesOption.value.orEmpty(),
            excludedActivitiesRaw = excludedActivitiesOption.value.orEmpty(),
            onlyReplaceExisting = onlyReplaceExistingOption.value == true,
            skipTranslucentForFixed = skipTranslucentOption.value != false,
            backupManifest = backupManifestOption.value != false,
            generateDetailedReport = detailedReportOption.value != false,
        )

        val (report, result) = OrientationManifestEngine.execute(config, logger)
        if (config.generateDetailedReport) {
            OrientationReportWriter.logReport(report, result, config, logger)
        } else {
            logger.info(
                "Screen Orientation Controller complete: ${result.totalModified} modified " +
                    "(replaced=${result.replacedCount}, added=${result.addedCount}, " +
                    "preserved=${result.preservedCount}, verified=${result.verifiedCount}, " +
                    "failures=${result.verificationFailures})."
            )
        }
    }
}
