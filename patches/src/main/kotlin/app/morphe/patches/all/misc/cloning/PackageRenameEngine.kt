package app.morphe.patches.all.misc.cloning

import app.morphe.patcher.StringComparisonType
import app.morphe.patcher.patch.packageMetadata
import app.morphe.patcher.patch.replaceStrings
import app.morphe.patcher.patch.resourceXml
import app.morphe.patcher.patch.resourceXmlOrNull
import app.morphe.patcher.string
import app.morphe.patcher.xml.XmlElement
import java.util.logging.Logger

internal val VALID_PACKAGE_NAME_REGEX = Regex("^[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+$")
internal val VALID_SUFFIX_REGEX = Regex("^(\\.[a-z][a-z0-9_]*)+$")

data class PackageRenameOptions(
    val newPackageName: String,
    val updateProviders: Boolean = true,
    val updatePermissions: Boolean = true,
    val updateTaskAffinity: Boolean = true,
    val updateDeepLinks: Boolean = false,
    val updateHardcodedDexRefs: Boolean = true,
    val customAppName: String = "",
    val appendLabelSuffix: String = "",
)

data class PackageRenameSummary(
    val oldPackage: String,
    val newPackage: String,
    val classesQualified: Int = 0,
    val providersUpdated: Int = 0,
    val permissionsUpdated: Int = 0,
    val actionsUpdated: Int = 0,
    val taskAffinitiesUpdated: Int = 0,
    val deepLinksUpdated: Int = 0,
    val dexStringsUpdated: Int = 0,
    val labelUpdated: Boolean = false,
)

/**
 * Shared, safe AndroidManifest.xml + DEX package-rename engine used by both
 * "Clone APK" and "Change package name".
 */
object PackageRenameEngine {
    fun apply(opts: PackageRenameOptions, logger: Logger): PackageRenameSummary {
        val oldPkg = packageMetadata.packageName
        val newPkg = opts.newPackageName.trim()

        require(VALID_PACKAGE_NAME_REGEX.matches(newPkg)) {
            "Invalid target package name: \"$newPkg\""
        }
        if (oldPkg == newPkg) {
            logger.info("Target package name matches original ($oldPkg); nothing to rename.")
            return PackageRenameSummary(oldPkg, newPkg)
        }

        var classesQualified = 0
        var providersUpdated = 0
        var permissionsUpdated = 0
        var actionsUpdated = 0
        var taskAffinitiesUpdated = 0
        var deepLinksUpdated = 0
        var labelRefName: String? = null
        var labelUpdated = false

        val authoritiesToRewrite = LinkedHashMap<String, String>()
        val permsToRewrite = LinkedHashMap<String, String>()

        // 1. Update AndroidManifest.xml in a single .use { ... } pass.
        resourceXml("AndroidManifest.xml").use { manifest ->
            val root = manifest.root
            root.setAttribute("package", newPkg)

            // Top-level <permission>, <permission-group>, <uses-permission>, <uses-permission-sdk-23>
            if (opts.updatePermissions) {
                for (tag in listOf("permission", "permission-group", "uses-permission", "uses-permission-sdk-23")) {
                    for (el in root.elements(tag)) {
                        val name = el.attribute("android:name") ?: continue
                        val updated = rewritePrefixed(name, oldPkg, newPkg)
                        if (updated != name) {
                            el.setAttribute("android:name", updated)
                            permsToRewrite[name] = updated
                            permissionsUpdated++
                        }
                    }
                }
            }

            val app = root.elements("application").firstOrNull()
            if (app != null) {
                // Qualify relative application class attributes before changing package name.
                for (attr in listOf("android:name", "android:appComponentFactory", "android:backupAgent", "android:manageSpaceActivity")) {
                    app.attribute(attr)?.let { raw ->
                        val fq = qualifyClassName(raw, oldPkg)
                        if (fq != raw) {
                            app.setAttribute(attr, fq)
                            classesQualified++
                        }
                    }
                }

                // Isolate application taskAffinity.
                if (opts.updateTaskAffinity) {
                    val aff = app.attribute("android:taskAffinity")
                    if (aff.isNullOrBlank()) {
                        app.setAttribute("android:taskAffinity", newPkg)
                        taskAffinitiesUpdated++
                    } else {
                        val updated = rewritePrefixed(aff, oldPkg, newPkg)
                        if (updated != aff) {
                            app.setAttribute("android:taskAffinity", updated)
                            taskAffinitiesUpdated++
                        }
                    }
                }

                // Handle app label (literal or @string/ reference).
                val currentLabel = app.attribute("android:label")
                val desiredCustom = opts.customAppName.trim()
                if (desiredCustom.isNotEmpty()) {
                    app.setAttribute("android:label", desiredCustom)
                    labelUpdated = true
                } else if (opts.appendLabelSuffix.isNotEmpty() && !currentLabel.isNullOrEmpty()) {
                    if (currentLabel.startsWith("@string/")) {
                        labelRefName = currentLabel.removePrefix("@string/")
                    } else if (!currentLabel.endsWith(opts.appendLabelSuffix)) {
                        app.setAttribute("android:label", "$currentLabel${opts.appendLabelSuffix}")
                        labelUpdated = true
                    }
                }

                // Rewrite component definitions.
                for (tag in listOf("activity", "activity-alias", "service", "receiver", "provider")) {
                    for (comp in app.elements(tag)) {
                        // Preserve absolute class names so runtime ClassLoader finds original classes.
                        comp.attribute("android:name")?.let { raw ->
                            val fq = qualifyClassName(raw, oldPkg)
                            if (fq != raw) {
                                comp.setAttribute("android:name", fq)
                                classesQualified++
                            }
                        }
                        if (tag == "activity-alias") {
                            comp.attribute("android:targetActivity")?.let { raw ->
                                val fq = qualifyClassName(raw, oldPkg)
                                if (fq != raw) {
                                    comp.setAttribute("android:targetActivity", fq)
                                    classesQualified++
                                }
                            }
                        }

                        // Rewrite component permissions matching original package prefix.
                        if (opts.updatePermissions) {
                            for (pAttr in listOf("android:permission", "android:readPermission", "android:writePermission")) {
                                comp.attribute(pAttr)?.let { p ->
                                    val np = rewritePrefixed(p, oldPkg, newPkg)
                                    if (np != p) {
                                        comp.setAttribute(pAttr, np)
                                        permsToRewrite[p] = np
                                        permissionsUpdated++
                                    }
                                }
                            }
                        }

                        // Isolate activity taskAffinity.
                        if (opts.updateTaskAffinity && (tag == "activity" || tag == "activity-alias")) {
                            comp.attribute("android:taskAffinity")?.let { aff ->
                                val updated = rewritePrefixed(aff, oldPkg, newPkg)
                                if (updated != aff) {
                                    comp.setAttribute("android:taskAffinity", updated)
                                    taskAffinitiesUpdated++
                                }
                            }
                        }

                        // Rewrite provider authorities to avoid INSTALL_FAILED_CONFLICTING_PROVIDER.
                        if (opts.updateProviders && tag == "provider") {
                            comp.attribute("android:authorities")?.let { rawAuth ->
                                val parts = rawAuth.split(";")
                                val updatedParts = parts.map { part ->
                                    val trimmed = part.trim()
                                    val rewritten = rewriteAuthority(trimmed, oldPkg, newPkg)
                                    if (rewritten != trimmed) {
                                        authoritiesToRewrite[trimmed] = rewritten
                                    }
                                    rewritten
                                }
                                val joined = updatedParts.joinToString(";")
                                if (joined != rawAuth) {
                                    comp.setAttribute("android:authorities", joined)
                                    providersUpdated++
                                }
                            }
                        }

                        // Rewrite custom intent actions/categories matching original package prefix.
                        for (intent in comp.elements("intent-filter")) {
                            for (action in intent.elements("action")) {
                                action.attribute("android:name")?.let { a ->
                                    val na = rewritePrefixed(a, oldPkg, newPkg)
                                    if (na != a) {
                                        action.setAttribute("android:name", na)
                                        actionsUpdated++
                                    }
                                }
                            }
                            for (cat in intent.elements("category")) {
                                cat.attribute("android:name")?.let { c ->
                                    val nc = rewritePrefixed(c, oldPkg, newPkg)
                                    if (nc != c) {
                                        cat.setAttribute("android:name", nc)
                                        actionsUpdated++
                                    }
                                }
                            }
                            if (opts.updateDeepLinks) {
                                for (data in intent.elements("data")) {
                                    data.attribute("android:scheme")?.let { scheme ->
                                        if (scheme == oldPkg || scheme.startsWith("$oldPkg.")) {
                                            data.setAttribute("android:scheme", rewritePrefixed(scheme, oldPkg, newPkg))
                                            deepLinksUpdated++
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Append label suffix inside res/values/strings.xml if android:label referenced @string/...
        if (!labelRefName.isNullOrEmpty() && opts.appendLabelSuffix.isNotEmpty()) {
            runCatching {
                resourceXmlOrNull("res/values/strings.xml")?.use { stringsXml ->
                    val target = stringsXml.elements("string").firstOrNull {
                        it.attribute("name") == labelRefName
                    }
                    if (target != null && !target.text.endsWith(opts.appendLabelSuffix)) {
                        target.text = "${target.text}${opts.appendLabelSuffix}"
                        labelUpdated = true
                    }
                }
            }.onFailure { err ->
                logger.warning("Could not append clone label suffix to @string/$labelRefName: ${err.message}")
            }
        }

        // 3. Optionally update hardcoded "<oldPkg>.<authority/permission>" strings in DEX.
        var dexUpdated = 0
        if (opts.updateHardcodedDexRefs && (authoritiesToRewrite.isNotEmpty() || permsToRewrite.isNotEmpty())) {
            val exactMap = LinkedHashMap<String, String>()
            exactMap.putAll(authoritiesToRewrite)
            exactMap.putAll(permsToRewrite)
            val prefixFilter = string("$oldPkg.", StringComparisonType.STARTS_WITH)
            dexUpdated = replaceStrings(prefixFilter) { _, _, raw ->
                exactMap[raw] ?: raw
            }
        }

        val summary = PackageRenameSummary(
            oldPackage = oldPkg,
            newPackage = newPkg,
            classesQualified = classesQualified,
            providersUpdated = providersUpdated,
            permissionsUpdated = permissionsUpdated,
            actionsUpdated = actionsUpdated,
            taskAffinitiesUpdated = taskAffinitiesUpdated,
            deepLinksUpdated = deepLinksUpdated,
            dexStringsUpdated = dexUpdated,
            labelUpdated = labelUpdated,
        )
        logger.info(
            "Package rename complete: $oldPkg -> $newPkg " +
                "(classesQualified=$classesQualified, providers=$providersUpdated, " +
                "permissions=$permissionsUpdated, actions=$actionsUpdated, " +
                "taskAffinity=$taskAffinitiesUpdated, deepLinks=$deepLinksUpdated, " +
                "dexStrings=$dexUpdated, labelUpdated=$labelUpdated)"
        )
        return summary
    }

    internal fun qualifyClassName(rawName: String, oldPkg: String): String {
        val name = rawName.trim()
        if (name.isEmpty()) return rawName
        return when {
            name.startsWith(".") -> "$oldPkg$name"
            !name.contains(".") -> "$oldPkg.$name"
            else -> name
        }
    }

    internal fun rewritePrefixed(value: String, oldPkg: String, newPkg: String): String = when {
        value == oldPkg -> newPkg
        value.startsWith("$oldPkg.") -> "$newPkg${value.removePrefix(oldPkg)}"
        else -> value
    }

    internal fun rewriteAuthority(value: String, oldPkg: String, newPkg: String): String = when {
        value == oldPkg -> newPkg
        value.startsWith("$oldPkg.") || value.startsWith("$oldPkg-") || value.startsWith("$oldPkg:") ->
            "$newPkg${value.removePrefix(oldPkg)}"
        else -> value
    }
}
