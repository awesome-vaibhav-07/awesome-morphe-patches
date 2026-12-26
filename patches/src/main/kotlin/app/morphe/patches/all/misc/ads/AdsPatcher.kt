package app.morphe.patches.all.misc.ads

import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.mutableClassDefBy
import app.morphe.patcher.patch.resourceXmlOrNull
import app.morphe.patcher.xml.XmlElement
import app.morphe.patches.all.misc.common.MalformedPayloadSanitizer
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import java.util.logging.Logger

/**
 * Applies verified, register-safe bytecode and resource modifications planned by [AdsAnalyzer].
 *
 * Design guarantees:
 * - Never deletes classes, methods, or XML view IDs (prevents NoClassDefFoundError & NPE).
 * - Preserves Application ID meta-data so unpatched Google Mobile Ads checks never throw.
 * - Uses descending instruction order during bytecode replacement.
 * - Verifies every edited opcode immediately after modification.
 */
object AdsPatcher {
    fun apply(report: AdsAnalysisReport, config: AdsConfig, logger: Logger): AdsPatchResult {
        var sdkInits = 0
        var banners = 0
        var interstitials = 0
        var appOpen = 0
        var nativeAds = 0
        var rewarded = 0
        var webViewAds = 0
        var layoutsCollapsed = 0
        var manifestDisabled = 0
        var manifestMeta = 0
        var permsRemoved = 0
        var boolFlags = 0
        var verified = 0
        var failedVerify = 0
        var skipped = 0
        val modifiedClasses = HashSet<String>()

        // 1. Apply bytecode edits.
        if (report.editTargets.isNotEmpty()) {
            val targetsByClass = report.editTargets.groupBy { it.classType }
            val classDefs = ArrayList<ClassDef>()
            classDefForEach { def ->
                if (def.type in targetsByClass) classDefs.add(def)
            }

            for (classDef in classDefs) {
                val origMethodsBySig = classDef.methods.associateBy { AdsAnalyzer.buildSignature(it) }
                val mutableClass = mutableClassDefBy(classDef)
                val byMethod = targetsByClass[classDef.type].orEmpty().groupBy { it.methodSignature }

                for ((sig, edits) in byMethod) {
                    val needsSanitize = edits.any { it.requiresDeadPayloadSanitize }
                    val origMethod = origMethodsBySig[sig]
                    val targetMethod: app.morphe.patcher.util.proxy.mutableTypes.MutableMethod
                    val indexMap: Map<Int, Int>?

                    if (needsSanitize && origMethod != null) {
                        val sanitized = runCatching {
                            MalformedPayloadSanitizer.buildSanitizedMethod(origMethod)
                        }.getOrElse { err ->
                            logger.warning(
                                "Skipping ${classDef.type}->$sig: dead-payload sanitization failed (${err.message})."
                            )
                            skipped += edits.size
                            continue
                        }
                        if (sanitized == null ||
                            !MalformedPayloadSanitizer.replaceMethod(mutableClass, sanitized.mutableMethod, sig)
                        ) {
                            logger.warning(
                                "Skipping ${classDef.type}->$sig: malformed ArrayPayload is reachable or cannot be safely padded."
                            )
                            skipped += edits.size
                            continue
                        }
                        targetMethod = sanitized.mutableMethod
                        indexMap = sanitized.indexMap
                    } else {
                        targetMethod = mutableClass.methods.firstOrNull {
                            AdsAnalyzer.buildSignature(it) == sig
                        } ?: continue
                        indexMap = null
                    }

                    val impl = runCatching { targetMethod.implementation }.getOrElse { err ->
                        logger.warning(
                            "Skipping ${classDef.type}->$sig: cannot build mutable implementation (${err.message})."
                        )
                        skipped += edits.size
                        continue
                    } ?: continue
                    var classTouched = false

                    for (edit in edits.sortedByDescending { indexMap?.get(it.instructionIndex) ?: it.instructionIndex }) {
                        val idx = indexMap?.get(edit.instructionIndex) ?: edit.instructionIndex
                        if (idx !in 0 until impl.instructions.size) {
                            skipped++
                            continue
                        }

                        val kind = edit.kind as AdEditKind.NopInvoke
                        val mrIdx = kind.moveResultIndex?.let { indexMap?.get(it) ?: it }
                        if (mrIdx != null && mrIdx in 0 until impl.instructions.size) {
                            val mr = impl.instructions[mrIdx]
                            if (mr.opcode == Opcode.MOVE_RESULT && mr is OneRegisterInstruction) {
                                val reg = mr.registerA
                                if (reg in 0..15) {
                                    impl.replaceInstruction(mrIdx, BuilderInstruction11n(Opcode.CONST_4, reg, 0))
                                } else if (reg in 16..255) {
                                    impl.replaceInstruction(mrIdx, BuilderInstruction21s(Opcode.CONST_16, reg, 0))
                                } else {
                                    skipped++
                                    continue
                                }
                            }
                        }

                        impl.replaceInstruction(idx, BuilderInstruction10x(Opcode.NOP))
                        if (impl.instructions[idx].opcode == Opcode.NOP) {
                            verified++
                        } else {
                            failedVerify++
                        }

                        classTouched = true
                        when (edit.category) {
                            AdCategory.SDK_INIT -> sdkInits++
                            AdCategory.BANNER -> banners++
                            AdCategory.INTERSTITIAL -> interstitials++
                            AdCategory.APP_OPEN -> appOpen++
                            AdCategory.NATIVE -> nativeAds++
                            AdCategory.REWARDED -> rewarded++
                            AdCategory.WEBVIEW_AD -> webViewAds++
                            else -> Unit
                        }
                    }

                    if (classTouched) modifiedClasses.add(classDef.type)
                }
            }
        }

        // 2. Collapse known ad container views in res/layout*/*.xml (0dp + gone, keeping android:id).
        if (config.collapseAdLayouts && report.layoutTargets.isNotEmpty()) {
            for (target in report.layoutTargets) {
                runCatching {
                    resourceXmlOrNull(target.relativePath)?.use { doc ->
                        val matchedNodes = ArrayList<XmlElement>()
                        AdsAnalyzer.collectMatchingElements(doc.root, AdsAnalyzer.AD_LAYOUT_VIEW_TAGS, matchedNodes)
                        for (el in matchedNodes) {
                            runCatching { el.setAttribute("android:layout_width", "0dp") }
                                .onFailure { runCatching { el.setAttribute("android:layout_width", "0.0dip") } }
                            runCatching { el.setAttribute("android:layout_height", "0dp") }
                                .onFailure { runCatching { el.setAttribute("android:layout_height", "0.0dip") } }
                            runCatching { el.setAttribute("android:visibility", "gone") }
                            layoutsCollapsed++
                        }
                    }
                }.onFailure { err ->
                    logger.warning("Could not collapse ad layout ${target.relativePath}: ${err.message}")
                    skipped++
                }
            }
        }

        // 3. Apply AndroidManifest.xml component disables, meta-data flags, and optional AD_ID removal.
        if ((config.disableAdComponents || config.removeAdIdPermission) && report.manifestTargets.isNotEmpty()) {
            runCatching {
                resourceXmlOrNull("AndroidManifest.xml")?.use { manifest ->
                    val root = manifest.root
                    if (config.removeAdIdPermission) {
                        val toRemove = root.children("uses-permission").filter {
                            it.attribute("android:name") in AdsAnalyzer.AD_PERMISSIONS
                        }
                        for (perm in toRemove) {
                            perm.remove()
                            permsRemoved++
                        }
                    }

                    if (config.disableAdComponents) {
                        val app = root.children("application").firstOrNull()
                        if (app != null) {
                            for (tag in listOf("activity", "service", "receiver")) {
                                for (comp in app.children(tag)) {
                                    val name = comp.attribute("android:name") ?: continue
                                    if (name in AdsAnalyzer.AD_MANIFEST_COMPONENTS) {
                                        comp.setAttribute("android:enabled", "false")
                                        manifestDisabled++
                                    }
                                }
                            }
                            for (meta in app.children("meta-data")) {
                                val name = meta.attribute("android:name") ?: continue
                                val targetVal = AdsAnalyzer.AD_MANIFEST_META_DISABLED[name] ?: continue
                                meta.setAttribute("android:value", targetVal)
                                manifestMeta++
                            }
                        }
                    }
                }
            }.onFailure { err ->
                logger.warning("Could not update AndroidManifest.xml for Ads Removal: ${err.message}")
                skipped++
            }
        }

        // 4. Update explicit ad-only flags in res/values/bools.xml.
        if (config.disableAdComponents && report.boolConfigKeys.isNotEmpty()) {
            val keySet = report.boolConfigKeys.toSet()
            runCatching {
                resourceXmlOrNull("res/values/bools.xml")?.use { doc ->
                    for (el in doc.root.elements("bool")) {
                        val name = el.attribute("name") ?: continue
                        if (name in keySet) {
                            el.text = "false"
                            boolFlags++
                        }
                    }
                }
            }.onFailure { err ->
                logger.warning("Could not update res/values/bools.xml for Ads Removal: ${err.message}")
                skipped++
            }
        }

        val result = AdsPatchResult(
            sdkInitsNeutralized = sdkInits,
            bannersNeutralized = banners,
            interstitialsNeutralized = interstitials,
            appOpenNeutralized = appOpen,
            nativeNeutralized = nativeAds,
            rewardedNeutralized = rewarded,
            webViewAdsNeutralized = webViewAds,
            layoutsCollapsed = layoutsCollapsed,
            manifestComponentsDisabled = manifestDisabled,
            manifestMetaUpdated = manifestMeta,
            permissionsRemoved = permsRemoved,
            boolFlagsDisabled = boolFlags,
            modifiedClasses = modifiedClasses.size,
            verifiedEdits = verified,
            failedVerifications = failedVerify,
            skippedTargets = skipped,
        )
        logger.info(
            "Ads Removal complete: ${result.totalBytecodePatched} bytecode call(s) across " +
                "${result.modifiedClasses} class(es), ${result.totalResourcePatched} resource/manifest edit(s) " +
                "(verified=$verified, failedVerify=$failedVerify, skipped=$skipped)."
        )
        return result
    }
}
