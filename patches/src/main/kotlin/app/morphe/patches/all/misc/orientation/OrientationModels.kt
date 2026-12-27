package app.morphe.patches.all.misc.orientation

/**
 * Exact AndroidManifest.xml android:screenOrientation specification entry.
 */
data class OrientationSpec(
    val displayName: String,
    val manifestValue: String,
    val minApi: Int,
    val isFixedOrientation: Boolean,
    val description: String,
)

object OrientationCatalog {
    val ALL_ORIENTATIONS: List<OrientationSpec> = listOf(
        OrientationSpec("Unspecified", "unspecified", 1, false, "System chooses the best orientation"),
        OrientationSpec("Behind", "behind", 1, false, "Uses the same orientation as the activity behind it"),
        OrientationSpec("Landscape", "landscape", 1, true, "Fixed landscape orientation"),
        OrientationSpec("Portrait", "portrait", 1, true, "Fixed portrait orientation"),
        OrientationSpec("Reverse Landscape", "reverseLandscape", 9, true, "Landscape rotated 180 degrees from normal"),
        OrientationSpec("Reverse Portrait", "reversePortrait", 9, true, "Portrait rotated 180 degrees from normal"),
        OrientationSpec("Sensor Landscape", "sensorLandscape", 9, true, "Landscape or reverse landscape via sensor"),
        OrientationSpec("Sensor Portrait", "sensorPortrait", 9, true, "Portrait or reverse portrait via sensor"),
        OrientationSpec("User Landscape", "userLandscape", 18, true, "Sensor landscape respecting user rotation lock"),
        OrientationSpec("User Portrait", "userPortrait", 18, true, "Sensor portrait respecting user rotation lock"),
        OrientationSpec("Sensor", "sensor", 1, false, "Uses device orientation sensor regardless of lock"),
        OrientationSpec("Full Sensor", "fullSensor", 9, false, "All 4 orientations via sensor regardless of lock"),
        OrientationSpec("User", "user", 1, false, "User's current preferred orientation"),
        OrientationSpec("Full User", "fullUser", 18, false, "All 4 orientations respecting user rotation lock"),
        OrientationSpec("No Sensor", "nosensor", 1, false, "Ignores physical orientation sensor"),
        OrientationSpec("Locked", "locked", 18, true, "Locks orientation to current rotation"),
    )

    val BY_VALUE: Map<String, OrientationSpec> = ALL_ORIENTATIONS.associateBy { it.manifestValue }

    val OPTION_VALUES: LinkedHashMap<String, String> = LinkedHashMap<String, String>().apply {
        for (spec in ALL_ORIENTATIONS) {
            put("${spec.displayName} (${spec.manifestValue})", spec.manifestValue)
        }
    }

    const val DEFAULT_VALUE = "fullUser"

    fun isValid(value: String?): Boolean = value != null && value in BY_VALUE
}

data class OrientationConfig(
    val selectedOrientation: String,
    val applyToAllActivities: Boolean,
    val includeActivityAliases: Boolean,
    val targetActivitiesRaw: String,
    val excludedActivitiesRaw: String,
    val onlyReplaceExisting: Boolean,
    val skipTranslucentForFixed: Boolean,
    val backupManifest: Boolean,
    val generateDetailedReport: Boolean,
)

data class ActivitySnapshot(
    val tag: String,
    val name: String,
    val resolvedName: String,
    val theme: String?,
    val hadOrientationAttr: Boolean,
    val originalOrientation: String?,
    val isPotentiallyTranslucent: Boolean,
)

enum class ActivityAction(val label: String) {
    REPLACED("REPLACED"),
    ADDED("ADDED"),
    UNCHANGED_SAME("UNCHANGED (already matches)"),
    PRESERVED_EXCLUDED("PRESERVED (excluded)"),
    PRESERVED_NOT_TARGETED("PRESERVED (not targeted)"),
    PRESERVED_NO_EXISTING("PRESERVED (no existing attr)"),
    SKIPPED_TRANSLUCENT("SKIPPED (translucent/dialog safety)"),
}

data class ActivityDecision(
    val snapshot: ActivitySnapshot,
    val action: ActivityAction,
    val newOrientation: String?,
)

data class OrientationAnalysisReport(
    val packageName: String,
    val minSdkVersion: Int?,
    val targetSdkVersion: Int?,
    val spec: OrientationSpec,
    val snapshots: List<ActivitySnapshot>,
    val decisions: List<ActivityDecision>,
    val unmatchedTargets: List<String>,
    val unmatchedExclusions: List<String>,
    val runtimeSetRequestedCount: Int,
    val warnings: List<String>,
    val backupCount: Int,
    val manifestError: String? = null,
)

data class OrientationPatchResult(
    val replacedCount: Int = 0,
    val addedCount: Int = 0,
    val unchangedCount: Int = 0,
    val preservedCount: Int = 0,
    val skippedTranslucentCount: Int = 0,
    val verifiedCount: Int = 0,
    val verificationFailures: Int = 0,
    val duplicateAttributesDetected: Int = 0,
    val rolledBack: Boolean = false,
) {
    val totalModified: Int
        get() = replacedCount + addedCount
}
