package app.morphe.patches.all.misc.cloning

import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.stringOption
import java.util.logging.Logger

@Suppress("unused")
val changePackageNamePatch = patch(
    name = "Change package name",
    description = "Renames the app's Android package ID to any valid custom package name while preserving relative component class names, isolating providers, and updating custom permissions.",
    default = false,
) {
    category("Cloning & Identity")

    val newPkgOption = stringOption(
        key = "newPackageName",
        default = "com.custom.morphe.app",
        title = "New package name",
        description = "Valid Android package name (e.g. com.example.myapp or io.custom.renamed).",
        required = true,
        validator = { it != null && VALID_PACKAGE_NAME_REGEX.matches(it.trim()) },
    )

    val customAppNameOption = stringOption(
        key = "customAppName",
        default = "",
        title = "Custom app name (optional)",
        description = "Optionally rename the app label shown on the home screen.",
        required = false,
    )

    val updateProvidersOption = booleanOption(
        key = "updateProviders",
        default = true,
        title = "Update provider authorities",
        description = "Rewrites manifest provider authorities prefixed with the original package name.",
        required = false,
    )

    val updatePermissionsOption = booleanOption(
        key = "updatePermissions",
        default = true,
        title = "Update custom permissions",
        description = "Rewrites app-scoped permissions prefixed with the original package name.",
        required = false,
    )

    val updateTaskAffinityOption = booleanOption(
        key = "updateTaskAffinity",
        default = true,
        title = "Update task affinity",
        description = "Sets android:taskAffinity to match the new package name.",
        required = false,
    )

    val updateDeepLinksOption = booleanOption(
        key = "updateDeepLinks",
        default = false,
        title = "Update custom URI schemes",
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
        val targetPkg = newPkgOption.value?.trim()
            ?: error("New package name is required.")
        PackageRenameEngine.apply(
            PackageRenameOptions(
                newPackageName = targetPkg,
                updateProviders = updateProvidersOption.value != false,
                updatePermissions = updatePermissionsOption.value != false,
                updateTaskAffinity = updateTaskAffinityOption.value != false,
                updateDeepLinks = updateDeepLinksOption.value == true,
                updateHardcodedDexRefs = updateDexRefsOption.value != false,
                customAppName = customAppNameOption.value.orEmpty(),
            ),
            Logger.getLogger("ChangePackageNamePatch"),
        )
    }
}
