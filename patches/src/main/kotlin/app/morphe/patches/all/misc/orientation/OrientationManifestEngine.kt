package app.morphe.patches.all.misc.orientation

import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.packageMetadata
import app.morphe.patcher.patch.resourceXml
import app.morphe.patcher.patch.resourceXmlOrNull
import app.morphe.patcher.xml.XmlElement
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import java.util.logging.Logger

/**
 * Analyses AndroidManifest.xml, captures an in-memory rollback backup of every
 * activity and activity-alias orientation state, applies validated edits without
 * introducing duplicate attributes, and verifies the resulting manifest.
 */
object OrientationManifestEngine {
    private const val ATTR_NAME = "android:name"
    private const val ATTR_THEME = "android:theme"
    private const val ATTR_ORIENTATION = "android:screenOrientation"

    private val TRANSLUCENT_THEME_MARKERS = listOf(
        "translucent",
        "dialog",
        "nodisplay",
        "floating",
    )

    private val SELECTOR_SPLIT_REGEX = Regex("[,;\\r\\n]+")

    fun parseSelectors(raw: String?): List<String> =
        raw.orEmpty()
            .split(SELECTOR_SPLIT_REGEX)
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()

    fun resolveActivityName(rawName: String, packageName: String): String = when {
        rawName.isEmpty() -> rawName
        rawName.startsWith(".") && packageName.isNotEmpty() -> "$packageName$rawName"
        !rawName.contains(".") && packageName.isNotEmpty() -> "$packageName.$rawName"
        else -> rawName
    }

    fun matchesSelector(rawName: String, resolvedName: String, selector: String, packageName: String): Boolean {
        val resolvedSel = resolveActivityName(selector, packageName)
        if (rawName.equals(selector, ignoreCase = false)) return true
        if (resolvedName.equals(resolvedSel, ignoreCase = false)) return true
        if (resolvedName.equals(selector, ignoreCase = false)) return true
        // Support simple short-class matching (e.g. "MainActivity" or obfuscated "a").
        if (!selector.contains(".")) {
            val shortName = resolvedName.substringAfterLast('.')
            if (shortName == selector) return true
        }
        return false
    }

    fun isPotentiallyTranslucent(themeAttr: String?): Boolean {
        if (themeAttr.isNullOrBlank()) return false
        val lower = themeAttr.lowercase()
        return TRANSLUCENT_THEME_MARKERS.any { lower.contains(it) }
    }

    fun countRuntimeSetRequestedOrientationCalls(): Int {
        var count = 0
        runCatching {
            classDefForEach { classDef ->
                for (method in classDef.methods) {
                    val impl = runCatching { method.implementation }.getOrNull() ?: continue
                    val insns = runCatching { impl.instructions }.getOrNull() ?: continue
                    for (insn in insns) {
                        val op = insn.opcode
                        if (op != Opcode.INVOKE_VIRTUAL &&
                            op != Opcode.INVOKE_VIRTUAL_RANGE &&
                            op != Opcode.INVOKE_SUPER &&
                            op != Opcode.INVOKE_SUPER_RANGE
                        ) {
                            continue
                        }
                        val mr = (insn as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                        if (mr.name == "setRequestedOrientation" &&
                            mr.parameterTypes.size == 1 &&
                            mr.parameterTypes[0].toString() == "I" &&
                            mr.returnType == "V"
                        ) {
                            count++
                        }
                    }
                }
            }
        }
        return count
    }

    fun execute(config: OrientationConfig, logger: Logger): Pair<OrientationAnalysisReport, OrientationPatchResult> {
        val packageName = runCatching { packageMetadata.packageName }.getOrDefault("")
        val spec = OrientationCatalog.BY_VALUE[config.selectedOrientation]
            ?: return OrientationAnalysisReport(
                packageName = packageName,
                minSdkVersion = null,
                targetSdkVersion = null,
                spec = OrientationCatalog.BY_VALUE.getValue(OrientationCatalog.DEFAULT_VALUE),
                snapshots = emptyList(),
                decisions = emptyList(),
                unmatchedTargets = emptyList(),
                unmatchedExclusions = emptyList(),
                runtimeSetRequestedCount = 0,
                warnings = listOf("Invalid orientation value '${config.selectedOrientation}'."),
                backupCount = 0,
                manifestError = "Invalid orientation value '${config.selectedOrientation}'.",
            ) to OrientationPatchResult()

        val targetSelectors = parseSelectors(config.targetActivitiesRaw)
        val excludedSelectors = parseSelectors(config.excludedActivitiesRaw)
        val runtimeCount = countRuntimeOrientationCallsSafe(logger)

        val snapshots = ArrayList<ActivitySnapshot>()
        val warnings = ArrayList<String>()
        var minSdk: Int? = null
        var targetSdk: Int? = null

        // Phase 1: Decode and analyse original AndroidManifest.xml (capture backup snapshot).
        val readResult = runCatching {
            resourceXmlOrNull("AndroidManifest.xml")?.use { manifest ->
                val root = manifest.root
                val usesSdk = root.children("uses-sdk").firstOrNull()
                minSdk = usesSdk?.attribute("android:minSdkVersion")?.toIntOrNull()
                targetSdk = usesSdk?.attribute("android:targetSdkVersion")?.toIntOrNull()

                val app = root.children("application").firstOrNull()
                    ?: error("AndroidManifest.xml has no <application> element.")

                val tags = if (config.includeActivityAliases) {
                    listOf("activity", "activity-alias")
                } else {
                    listOf("activity")
                }

                for (tag in tags) {
                    for (el in app.children(tag)) {
                        val rawName = el.attribute(ATTR_NAME).orEmpty()
                        val resolved = resolveActivityName(rawName, packageName)
                        val theme = el.attribute(ATTR_THEME)
                        val hadAttr = el.hasAttribute(ATTR_ORIENTATION)
                        val origOrient = el.attribute(ATTR_ORIENTATION)
                        snapshots.add(
                            ActivitySnapshot(
                                tag = tag,
                                name = rawName,
                                resolvedName = resolved,
                                theme = theme,
                                hadOrientationAttr = hadAttr,
                                originalOrientation = origOrient,
                                isPotentiallyTranslucent = isPotentiallyTranslucent(theme),
                            )
                        )
                    }
                }
            } ?: error("AndroidManifest.xml not found in APK.")
        }

        if (readResult.isFailure) {
            val errMsg = readResult.exceptionOrNull()?.message ?: "Failed to decode AndroidManifest.xml."
            warnings.add("Manifest decode error: $errMsg")
            warnings.add("If this is a split APK, apply this patch to the base APK (not config splits).")
            return OrientationAnalysisReport(
                packageName = packageName,
                minSdkVersion = minSdk,
                targetSdkVersion = targetSdk,
                spec = spec,
                snapshots = emptyList(),
                decisions = emptyList(),
                unmatchedTargets = targetSelectors,
                unmatchedExclusions = excludedSelectors,
                runtimeSetRequestedCount = runtimeCount,
                warnings = warnings,
                backupCount = 0,
                manifestError = errMsg,
            ) to OrientationPatchResult()
        }

        // Phase 2: API compatibility & device behavior warnings.
        if (minSdk != null && minSdk!! < spec.minApi) {
            warnings.add(
                "Compatibility warning: '${spec.manifestValue}' requires Android API ${spec.minApi}+, " +
                    "but APK minSdkVersion is $minSdk. Older devices may ignore or reject this value."
            )
        }
        if (targetSdk != null && targetSdk!! >= 36 && spec.isFixedOrientation) {
            warnings.add(
                "Android 16+ (API 36+) note: targetSdkVersion is $targetSdk. On large screens (sw >= 600dp), " +
                    "Android 16 may ignore fixed orientation '${spec.manifestValue}'."
            )
        }
        if (runtimeCount > 0) {
            warnings.add(
                "Runtime override note: Detected $runtimeCount call(s) to setRequestedOrientation() in DEX. " +
                    "Manifest orientation may still be overridden dynamically by the app at runtime."
            )
        }
        if (!config.applyToAllActivities && targetSelectors.isEmpty()) {
            warnings.add(
                "applyToAllActivities is false and targetActivities is empty; no activities will be modified."
            )
        }
        if (snapshots.isEmpty()) {
            warnings.add("No <activity> declarations found in AndroidManifest.xml (base split APK required).")
        }

        // Phase 3: Build per-Activity plan.
        val matchedTargets = HashSet<String>()
        val matchedExclusions = HashSet<String>()
        val decisions = ArrayList<ActivityDecision>(snapshots.size)

        for (snap in snapshots) {
            val exclHits = excludedSelectors.filter { matchesSelector(snap.name, snap.resolvedName, it, packageName) }
            matchedExclusions.addAll(exclHits)
            if (exclHits.isNotEmpty()) {
                decisions.add(ActivityDecision(snap, ActivityAction.PRESERVED_EXCLUDED, snap.originalOrientation))
                continue
            }

            val targeted = if (config.applyToAllActivities) {
                true
            } else {
                val hits = targetSelectors.filter { matchesSelector(snap.name, snap.resolvedName, it, packageName) }
                matchedTargets.addAll(hits)
                hits.isNotEmpty()
            }

            if (!targeted) {
                decisions.add(ActivityDecision(snap, ActivityAction.PRESERVED_NOT_TARGETED, snap.originalOrientation))
                continue
            }

            if (config.onlyReplaceExisting && !snap.hadOrientationAttr) {
                decisions.add(ActivityDecision(snap, ActivityAction.PRESERVED_NO_EXISTING, null))
                continue
            }

            if (snap.isPotentiallyTranslucent && spec.isFixedOrientation) {
                if (config.skipTranslucentForFixed) {
                    warnings.add(
                        "Skipped '${snap.name}' (theme=${snap.theme}): fixed orientation on translucent/dialog " +
                            "activities can crash on Android 8.0 (API 26) with IllegalStateException."
                    )
                    decisions.add(ActivityDecision(snap, ActivityAction.SKIPPED_TRANSLUCENT, snap.originalOrientation))
                    continue
                } else {
                    warnings.add(
                        "Caution on '${snap.name}' (theme=${snap.theme}): fixed orientation on translucent/dialog " +
                            "activities may crash on Android 8.0 (API 26)."
                    )
                }
            }

            val action = when {
                snap.originalOrientation == spec.manifestValue -> ActivityAction.UNCHANGED_SAME
                snap.hadOrientationAttr -> ActivityAction.REPLACED
                else -> ActivityAction.ADDED
            }
            decisions.add(ActivityDecision(snap, action, spec.manifestValue))
        }

        val unmatchedTargets = if (config.applyToAllActivities) {
            emptyList()
        } else {
            targetSelectors.filter { it !in matchedTargets }
        }
        val unmatchedExclusions = excludedSelectors.filter { it !in matchedExclusions }
        for (missing in unmatchedTargets) {
            warnings.add("Target activity not found in AndroidManifest.xml: '$missing'")
        }
        for (missing in unmatchedExclusions) {
            warnings.add("Excluded activity not found in AndroidManifest.xml: '$missing'")
        }

        val report = OrientationAnalysisReport(
            packageName = packageName,
            minSdkVersion = minSdk,
            targetSdkVersion = targetSdk,
            spec = spec,
            snapshots = snapshots,
            decisions = decisions,
            unmatchedTargets = unmatchedTargets,
            unmatchedExclusions = unmatchedExclusions,
            runtimeSetRequestedCount = runtimeCount,
            warnings = warnings,
            backupCount = if (config.backupManifest) snapshots.size else 0,
        )

        val toApply = decisions.filter { it.action == ActivityAction.REPLACED || it.action == ActivityAction.ADDED }
        if (toApply.isEmpty()) {
            if (config.generateDetailedReport) {
                writeManifestAuditMetadata(config, report, OrientationPatchResult(), logger)
            }
            return report to OrientationPatchResult(
                unchangedCount = decisions.count { it.action == ActivityAction.UNCHANGED_SAME },
                preservedCount = decisions.count {
                    it.action == ActivityAction.PRESERVED_EXCLUDED ||
                        it.action == ActivityAction.PRESERVED_NOT_TARGETED ||
                        it.action == ActivityAction.PRESERVED_NO_EXISTING
                },
                skippedTranslucentCount = decisions.count { it.action == ActivityAction.SKIPPED_TRANSLUCENT },
            )
        }

        // Phase 4: Apply manifest edits with rollback safety from in-memory backup.
        var replaced = 0
        var added = 0
        var rolledBack = false
        val appliedEntries = ArrayList<ActivitySnapshot>()

        val editError = runCatching {
            resourceXml("AndroidManifest.xml").use { manifest ->
                val app = manifest.root.children("application").firstOrNull()
                    ?: error("AndroidManifest.xml missing <application>.")

                val decisionsByKey = toApply.associateBy { "${it.snapshot.tag}|${it.snapshot.name}" }
                val tags = if (config.includeActivityAliases) listOf("activity", "activity-alias") else listOf("activity")
                val usedKeys = HashSet<String>()

                for (tag in tags) {
                    for (el in app.children(tag)) {
                        val name = el.attribute(ATTR_NAME).orEmpty()
                        val key = "$tag|$name"
                        if (key in usedKeys) continue
                        val decision = decisionsByKey[key] ?: continue
                        usedKeys.add(key)

                        // Guard against any pre-existing duplicate attribute before setting.
                        el.setAttribute(ATTR_ORIENTATION, spec.manifestValue)
                        appliedEntries.add(decision.snapshot)
                        if (decision.action == ActivityAction.REPLACED) replaced++ else added++
                    }
                }
            }
        }.exceptionOrNull()

        if (editError != null) {
            warnings.add("Manifest edit failed (${editError.message}); attempting rollback from backup.")
            if (config.backupManifest && appliedEntries.isNotEmpty()) {
                rolledBack = rollbackManifest(appliedEntries, logger)
            }
            return report.copy(warnings = warnings) to OrientationPatchResult(rolledBack = rolledBack)
        }

        // Phase 5: Post-edit verification pass (no duplicates, exact expected values, exclusions intact).
        var verified = 0
        var failures = 0
        var duplicates = 0

        runCatching {
            resourceXmlOrNull("AndroidManifest.xml")?.use { manifest ->
                val app = manifest.root.children("application").firstOrNull() ?: return@use
                val expectedByKey = decisions.associateBy { "${it.snapshot.tag}|${it.snapshot.name}" }
                val tags = if (config.includeActivityAliases) listOf("activity", "activity-alias") else listOf("activity")

                for (tag in tags) {
                    for (el in app.children(tag)) {
                        val name = el.attribute(ATTR_NAME).orEmpty()
                        val decision = expectedByKey["$tag|$name"] ?: continue
                        val attrCount = el.attributeNames.count { it == ATTR_ORIENTATION }
                        if (attrCount > 1) {
                            duplicates++
                            failures++
                            continue
                        }
                        val actual = el.attribute(ATTR_ORIENTATION)
                        when (decision.action) {
                            ActivityAction.REPLACED,
                            ActivityAction.ADDED,
                            ActivityAction.UNCHANGED_SAME,
                            -> {
                                if (actual == spec.manifestValue) verified++ else failures++
                            }
                            ActivityAction.PRESERVED_EXCLUDED,
                            ActivityAction.PRESERVED_NOT_TARGETED,
                            ActivityAction.PRESERVED_NO_EXISTING,
                            ActivityAction.SKIPPED_TRANSLUCENT,
                            -> {
                                if (actual == decision.snapshot.originalOrientation) verified++ else failures++
                            }
                        }
                    }
                }
            }
        }.onFailure { err ->
            warnings.add("Post-edit manifest verification failed: ${err.message}")
            failures++
        }

        val result = OrientationPatchResult(
            replacedCount = replaced,
            addedCount = added,
            unchangedCount = decisions.count { it.action == ActivityAction.UNCHANGED_SAME },
            preservedCount = decisions.count {
                it.action == ActivityAction.PRESERVED_EXCLUDED ||
                    it.action == ActivityAction.PRESERVED_NOT_TARGETED ||
                    it.action == ActivityAction.PRESERVED_NO_EXISTING
            },
            skippedTranslucentCount = decisions.count { it.action == ActivityAction.SKIPPED_TRANSLUCENT },
            verifiedCount = verified,
            verificationFailures = failures,
            duplicateAttributesDetected = duplicates,
            rolledBack = rolledBack,
        )

        if (config.generateDetailedReport) {
            writeManifestAuditMetadata(config, report, result, logger)
        }

        return report.copy(warnings = warnings) to result
    }

    private fun rollbackManifest(applied: List<ActivitySnapshot>, logger: Logger): Boolean {
        return runCatching {
            val backupMap = applied.associateBy { "${it.tag}|${it.name}" }
            resourceXml("AndroidManifest.xml").use { manifest ->
                val app = manifest.root.children("application").firstOrNull() ?: return@use
                for (tag in listOf("activity", "activity-alias")) {
                    for (el in app.children(tag)) {
                        val name = el.attribute(ATTR_NAME).orEmpty()
                        val snap = backupMap["$tag|$name"] ?: continue
                        if (snap.hadOrientationAttr && snap.originalOrientation != null) {
                            el.setAttribute(ATTR_ORIENTATION, snap.originalOrientation)
                        } else {
                            el.removeAttribute(ATTR_ORIENTATION)
                        }
                    }
                }
            }
            logger.info("Rolled back ${applied.size} activity orientation attribute(s) from in-memory backup.")
        }.isSuccess
    }

    private fun writeManifestAuditMetadata(
        config: OrientationConfig,
        report: OrientationAnalysisReport,
        result: OrientationPatchResult,
        logger: Logger,
    ) {
        runCatching {
            resourceXmlOrNull("AndroidManifest.xml")?.use { manifest ->
                val app = manifest.root.children("application").firstOrNull() ?: return@use
                setOrAppendMetaData(app, "morphe.screen_orientation.target", config.selectedOrientation)
                setOrAppendMetaData(app, "morphe.screen_orientation.modified", result.totalModified.toString())
                setOrAppendMetaData(app, "morphe.screen_orientation.verified", result.verifiedCount.toString())
                setOrAppendMetaData(app, "morphe.screen_orientation.backup_entries", report.backupCount.toString())
            }
        }.onFailure { err ->
            logger.warning("Could not write Screen Orientation Controller audit metadata: ${err.message}")
        }
    }

    private fun setOrAppendMetaData(application: XmlElement, name: String, value: String) {
        val existing = application.children("meta-data").firstOrNull {
            it.attribute(ATTR_NAME) == name
        }
        if (existing != null) {
            existing.setAttribute("android:value", value)
        } else {
            application.appendChild("meta-data") {
                setAttribute(ATTR_NAME, name)
                setAttribute("android:value", value)
            }
        }
    }

    private fun countRuntimeOrientationCallsSafe(logger: Logger): Int =
        runCatching { countRuntimeSetRequestedOrientationCalls() }.getOrElse { err ->
            logger.warning("Skipped runtime setRequestedOrientation scan: ${err.message}")
            0
        }
}
