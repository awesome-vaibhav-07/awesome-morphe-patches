package app.morphe.patches.all.misc.cloning

import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.packageMetadata
import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.stringOption
import java.util.logging.Logger

@Suppress("unused")
val cloneApkPatch = patch(
    name = "Clone APK",
    description = "Creates an installable clone of the app alongside the original by appending a package suffix (or using a custom package name), isolating providers, custom permissions, and task affinities.",
    default = false,
) {
    category("Cloning & Identity")

    val cloneSuffixOption = stringOption(
        key = "cloneSuffix",
        default = ".clone",
        values = linkedMapOf(
            ".clone (Default)" to ".clone",
            ".alt" to ".alt",
            ".work" to ".work",
            ".copy" to ".copy",
            ".v2" to ".v2",
        ),
        title = "Clone package suffix",
        description = "Suffix appended to the original package name (ignored if Custom package name is set).",
        required = true,
        validator = { it != null && VALID_SUFFIX_REGEX.matches(it.trim()) },
    )

    val customPkgOption = stringOption(
        key = "customPackageName",
        default = "",
        title = "Custom package name (optional)",
        description = "Override the full cloned package name instead of appending a suffix (e.g. com.example.app.clone).",
        required = false,
        validator = { it.isNullOrBlank() || VALID_PACKAGE_NAME_REGEX.matches(it.trim()) },
    )

    val labelSuffixOption = stringOption(
        key = "labelSuffix",
        default = " (Clone)",
        title = "App name suffix",
        description = "Appended to the launcher label so you can tell the clone apart. Leave blank to keep original.",
        required = false,
    )

    val customAppNameOption = stringOption(
        key = "customAppName",
        default = "",
        title = "Custom app name (optional)",
        description = "Replaces the app label entirely (overrides App name suffix).",
        required = false,
    )

    val updateProvidersOption = booleanOption(
        key = "updateProviders",
        default = true,
        title = "Isolate provider authorities",
        description = "Prevents INSTALL_FAILED_CONFLICTING_PROVIDER when installing alongside the original app.",
        required = false,
    )

    val updatePermissionsOption = booleanOption(
        key = "updatePermissions",
        default = true,
        title = "Isolate custom permissions",
        description = "Rewrites app-scoped permissions to prevent INSTALL_FAILED_DUPLICATE_PERMISSION.",
        required = false,
    )

    val updateTaskAffinityOption = booleanOption(
        key = "updateTaskAffinity",
        default = true,
        title = "Separate recents task affinity",
        description = "Keeps the cloned app's recents card separate from the original app.",
        required = false,
    )

    val updateDeepLinksOption = booleanOption(
        key = "updateDeepLinks",
        default = false,
        title = "Isolate custom URI schemes",
        description = "Rewrites intent-filter data schemes that match the original package name.",
        required = false,
    )

    val updateDexRefsOption = booleanOption(
        key = "updateHardcodedDexRefs",
        default = true,
        title = "Update hardcoded authority/permission strings",
        description = "Updates exact DEX string matches for rewritten provider authorities and custom permissions.",
        required = false,
    )

    execute {
        val logger = Logger.getLogger("CloneApkPatch")
        val origPkg = packageMetadata.packageName
        val customPkg = customPkgOption.value?.trim().orEmpty()
        val suffix = cloneSuffixOption.value?.trim().takeUnless { it.isNullOrEmpty() } ?: ".clone"
        val targetPkg = if (customPkg.isNotEmpty()) customPkg else "$origPkg$suffix"

        PackageRenameEngine.apply(
            PackageRenameOptions(
                newPackageName = targetPkg,
                updateProviders = updateProvidersOption.value != false,
                updatePermissions = updatePermissionsOption.value != false,
                updateTaskAffinity = updateTaskAffinityOption.value != false,
                updateDeepLinks = updateDeepLinksOption.value == true,
                updateHardcodedDexRefs = updateDexRefsOption.value != false,
                customAppName = customAppNameOption.value.orEmpty(),
                appendLabelSuffix = labelSuffixOption.value.orEmpty(),
            ),
            logger,
        )
    }
}
