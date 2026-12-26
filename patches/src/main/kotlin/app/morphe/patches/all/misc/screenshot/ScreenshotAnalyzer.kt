package app.morphe.patches.all.misc.screenshot

import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.packageMetadata
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction3rc
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference

/**
 * Static multidex analyzer that identifies screenshot and screen-recording
 * protection mechanisms across Window/LayoutParams, SurfaceView, Activity/WindowManager
 * capture & recording callbacks, lifecycle callbacks, and MediaDrm hardware surfaces.
 */
object ScreenshotAnalyzer {
    const val FLAG_SECURE = 0x2000 // 8192

    private val WINDOW_DESCRIPTOR = "Landroid/view/Window;"
    private val LAYOUT_PARAMS_DESCRIPTOR = "Landroid/view/WindowManager\$LayoutParams;"
    private val SURFACE_VIEW_DESCRIPTOR = "Landroid/view/SurfaceView;"
    private val ACTIVITY_DESCRIPTOR = "Landroid/app/Activity;"
    private val WINDOW_MANAGER_DESCRIPTOR = "Landroid/view/WindowManager;"

    private val FRAMEWORK_PREFIXES = listOf(
        "Ljava/",
        "Ljavax/",
        "Lkotlin/",
        "Lkotlinx/",
        "Landroidx/core/",
        "Landroidx/compose/foundation/",
        "Landroidx/compose/runtime/",
        "Landroidx/compose/animation/",
        "Landroidx/collection/",
        "Landroidx/lifecycle/",
        "Ldalvik/",
        "Lsun/",
        "Lorg/intellij/",
        "Lorg/jetbrains/",
    )

    private val LIFECYCLE_MARKERS = listOf(
        "Landroid/app/Application\$ActivityLifecycleCallbacks;",
        "Landroid/app/Dialog;",
        "Landroid/app/DialogFragment;",
        "Landroidx/fragment/app/DialogFragment;",
        "Lcom/google/android/material/bottomsheet/BottomSheetDialog;",
        "Landroid/widget/PopupWindow;",
        "Landroid/app/Presentation;",
    )

    private val SCREENSHOT_PATH_MARKERS = listOf(
        "screenshots",
        "dcim/screenshots",
        "pictures/screenshots",
        "screenshot",
    )

    fun analyze(config: ScreenshotBypassConfig): ScreenshotAnalysisReport {
        val packageName = runCatching { packageMetadata.packageName }.getOrDefault("unknown")
        val findings = ArrayList<ScreenshotFinding>()
        val editTargets = ArrayList<BytecodeEditTarget>()
        val lifecycleClassesWithFlags = HashSet<String>()
        val seenInformational = HashSet<String>()

        var scanned = 0
        var skipped = 0

        classDefForEach { classDef ->
            val type = classDef.type
            if (FRAMEWORK_PREFIXES.any { type.startsWith(it) }) {
                skipped++
                return@classDefForEach
            }
            scanned++

            val isLifecycleOrDialog = isLifecycleOrDialogClass(classDef)
            val isMediaObserver = isObserverClass(classDef)

            for (method in classDef.methods) {
                val impl = method.implementation ?: continue
                val instructions = impl.instructions.toList()
                val methodSig = buildSignature(method)
                val isLifecycleMethod = isLifecycleOrDialog ||
                    method.name in setOf("onCreate", "onResume", "onStart", "onWindowFocusChanged", "onActivityResumed", "onActivityCreated")

                for (index in instructions.indices) {
                    val insn = instructions[index]

                    // 1. Deep analysis: detect screenshot ContentObserver / FileObserver heuristics.
                    if (config.deepAnalysis && isMediaObserver &&
                        insn is ReferenceInstruction && insn.reference is StringReference
                    ) {
                        val s = (insn.reference as StringReference).string.lowercase()
                        if (SCREENSHOT_PATH_MARKERS.any { s.contains(it) }) {
                            val key = "OBS|$type|${method.name}"
                            if (seenInformational.add(key)) {
                                findings.add(
                                    ScreenshotFinding(
                                        category = ProtectionCategory.SCREENSHOT_OBSERVER,
                                        status = BypassStatus.PARTIAL,
                                        classType = type,
                                        methodName = method.name,
                                        instructionIndex = index,
                                        detail = "Observer references screenshot path/keyword (\"$s\")",
                                        proposedAction = "Reported only — modifying ContentObserver/FileObserver can break gallery/media features.",
                                        inLifecycleOrDialog = isLifecycleMethod,
                                    )
                                )
                            }
                        }
                    }

                    // 2. Detect WindowManager.LayoutParams.flags field writes containing FLAG_SECURE.
                    if (insn is ReferenceInstruction && insn.reference is FieldReference &&
                        (insn.opcode == Opcode.IPUT || insn.opcode == Opcode.IPUT_QUICK)
                    ) {
                        val field = insn.reference as FieldReference
                        if (field.definingClass == LAYOUT_PARAMS_DESCRIPTOR && field.name == "flags" && field.type == "I") {
                            val valueReg = (insn as? TwoRegisterInstruction)?.registerA ?: continue
                            val constHit = backtrackIntLiteral(instructions, index, valueReg, if (config.deepAnalysis) 18 else 10)
                            val containsSecure = constHit != null && (constHit.value and FLAG_SECURE) != 0
                            if (containsSecure || (config.deepAnalysis && methodHasFlagSecureLiteral(instructions))) {
                                if (isLifecycleMethod) lifecycleClassesWithFlags.add(type)
                                val wantPatch = config.enableScreenshotBypass || config.enableScreenRecordingBypass
                                val literalIdx = if (constHit != null && containsSecure) constHit.index else null
                                val newLit = if (constHit != null) constHit.value and FLAG_SECURE.inv() else 0
                                val canPatch = wantPatch && (literalIdx != null || valueReg in 0..15)
                                findings.add(
                                    ScreenshotFinding(
                                        category = ProtectionCategory.LAYOUT_PARAMS_FLAGS,
                                        status = if (canPatch) BypassStatus.BYPASSABLE else BypassStatus.PARTIAL,
                                        classType = type,
                                        methodName = method.name,
                                        instructionIndex = index,
                                        detail = if (containsSecure) {
                                            "LayoutParams.flags write includes FLAG_SECURE (0x${Integer.toHexString(constHit!!.value)})"
                                        } else {
                                            "Dynamic LayoutParams.flags write in method referencing 0x2000"
                                        },
                                        proposedAction = if (canPatch) {
                                            if (literalIdx != null) "Clear bit 0x2000 in literal -> 0x${Integer.toHexString(newLit)}"
                                            else "Insert and-int/lit16 v$valueReg, v$valueReg, -0x2001 before iput"
                                        } else {
                                            "Reported only (register > 15 or bypass disabled)"
                                        },
                                        inLifecycleOrDialog = isLifecycleMethod,
                                    )
                                )
                                if (canPatch) {
                                    editTargets.add(
                                        BytecodeEditTarget(
                                            classType = type,
                                            methodSignature = methodSig,
                                            methodName = method.name,
                                            instructionIndex = index,
                                            category = ProtectionCategory.LAYOUT_PARAMS_FLAGS,
                                            kind = EditKind.ClearFlagSecureBit(valueReg, literalIdx, newLit),
                                            detail = "LayoutParams.flags write",
                                        )
                                    )
                                }
                            }
                        }
                        continue
                    }

                    // 3. Inspect method invocations.
                    if (insn !is ReferenceInstruction || insn.reference !is MethodReference) continue
                    val ref = insn.reference as MethodReference
                    val def = ref.definingClass
                    val name = ref.name

                    // Hardware / Widevine DRM surface reporting (never claimed bypassed).
                    if (def == "Landroid/media/MediaDrm;" && name == "getKeyRequest") {
                        val key = "DRM|$type"
                        if (seenInformational.add(key)) {
                            findings.add(
                                ScreenshotFinding(
                                    category = ProtectionCategory.HARDWARE_DRM,
                                    status = BypassStatus.NOT_BYPASSABLE,
                                    classType = type,
                                    methodName = method.name,
                                    instructionIndex = index,
                                    detail = "Widevine / MediaDrm key request ($def->$name)",
                                    proposedAction = "Cannot bypass hardware DRM black-screen protection by clearing FLAG_SECURE.",
                                )
                            )
                        }
                        continue
                    }

                    // Window.setFlags(flags, mask)
                    if (def == WINDOW_DESCRIPTOR && name == "setFlags" && ref.parameterTypes.size == 2) {
                        val flagReg = getArgRegister(insn, 1) ?: continue
                        val maskReg = getArgRegister(insn, 2)
                        val constHit = backtrackIntLiteral(instructions, index, flagReg, if (config.deepAnalysis) 18 else 10)
                        val maskHit = maskReg?.let { backtrackIntLiteral(instructions, index, it, 12) }

                        val flagHasSecure = constHit != null && (constHit.value and FLAG_SECURE) != 0
                        val maskHasSecure = maskHit != null && (maskHit.value and FLAG_SECURE) != 0
                        val hasBranchBetween = constHit != null && hasControlFlowBetween(instructions, constHit.index, index)
                        // Only treat as an explicit clear when `const 0` flows straight into setFlags(0, FLAG_SECURE)
                        // with NO branching/goto in between (prevents skipping Compose DialogWrapper `Ll3/w;->u2`!).
                        val isExplicitClear = constHit != null &&
                            constHit.value == 0 &&
                            maskHasSecure &&
                            !hasBranchBetween
                        if (isExplicitClear && config.preserveAppFunctionality) {
                            continue
                        }

                        // Also detect branched FLAG_SECURE merges like Compose DialogWrapper:
                        //   branch A: move vFlags, vMask (0x2000) -> goto setFlags
                        //   branch B: const/16 vFlags, 0xdfff (-0x2001)
                        val branchedSecure = maskHasSecure && (hasBranchBetween || constHit == null || constHit.value == FLAG_SECURE.inv())
                        val shouldFlag = flagHasSecure || maskHasSecure || !config.preserveAppFunctionality || config.deepAnalysis
                        if (!shouldFlag) continue

                        if (isLifecycleMethod) lifecycleClassesWithFlags.add(type)
                        val wantPatch = config.enableScreenshotBypass || config.enableScreenRecordingBypass
                        val canPatch = wantPatch && (flagHasSecure || maskHasSecure || !config.preserveAppFunctionality) && flagReg in 0..15

                        findings.add(
                            ScreenshotFinding(
                                category = if (isLifecycleMethod) ProtectionCategory.LIFECYCLE_DYNAMIC_FLAG else ProtectionCategory.WINDOW_SET_FLAGS,
                                status = if (canPatch) BypassStatus.BYPASSABLE else BypassStatus.PARTIAL,
                                classType = type,
                                methodName = method.name,
                                instructionIndex = index,
                                detail = when {
                                    branchedSecure -> "Window.setFlags(branched, 0x${Integer.toHexString(maskHit!!.value)}) [e.g. Compose SecureFlagPolicy]"
                                    flagHasSecure -> "Window.setFlags(0x${Integer.toHexString(constHit!!.value)}, ...)"
                                    maskHasSecure -> "Window.setFlags(dynamic, 0x${Integer.toHexString(maskHit!!.value)})"
                                    else -> "Window.setFlags(dynamic, dynamic) — no static 0x2000 literal observed"
                                },
                                proposedAction = if (canPatch) {
                                    if (flagReg == maskReg) {
                                        "Zero FLAG_SECURE register v$flagReg before setFlags(v$flagReg, v$flagReg)"
                                    } else {
                                        "Clear bit 0x2000 from flags arg v$flagReg (keeps mask intact so FLAG_SECURE is actively cleared)"
                                    }
                                } else {
                                    "Reported only — non-FLAG_SECURE call preserved"
                                },
                                inLifecycleOrDialog = isLifecycleMethod,
                            )
                        )
                        if (canPatch) {
                            editTargets.add(
                                BytecodeEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    methodName = method.name,
                                    instructionIndex = index,
                                    category = ProtectionCategory.WINDOW_SET_FLAGS,
                                    kind = EditKind.ClearFlagSecureBit(flagReg, null, 0),
                                    detail = if (branchedSecure) "Window.setFlags() [branched]" else "Window.setFlags()",
                                )
                            )
                        }
                        continue
                    }

                    // Window.addFlags(flags)
                    if (def == WINDOW_DESCRIPTOR && name == "addFlags" && ref.parameterTypes.size == 1) {
                        val flagReg = getArgRegister(insn, 1) ?: continue
                        val constHit = backtrackIntLiteral(instructions, index, flagReg, if (config.deepAnalysis) 18 else 10)
                        val flagHasSecure = constHit != null && (constHit.value and FLAG_SECURE) != 0
                        val shouldFlag = flagHasSecure || !config.preserveAppFunctionality || config.deepAnalysis
                        if (!shouldFlag) continue

                        if (isLifecycleMethod) lifecycleClassesWithFlags.add(type)
                        val wantPatch = config.enableScreenshotBypass || config.enableScreenRecordingBypass
                        val canPatch = wantPatch && (flagHasSecure || !config.preserveAppFunctionality) && flagReg in 0..15

                        findings.add(
                            ScreenshotFinding(
                                category = if (isLifecycleMethod) ProtectionCategory.LIFECYCLE_DYNAMIC_FLAG else ProtectionCategory.WINDOW_ADD_FLAGS,
                                status = if (canPatch) BypassStatus.BYPASSABLE else BypassStatus.PARTIAL,
                                classType = type,
                                methodName = method.name,
                                instructionIndex = index,
                                detail = if (flagHasSecure) {
                                    "Window.addFlags(0x${Integer.toHexString(constHit!!.value)})"
                                } else {
                                    "Window.addFlags(dynamic)"
                                },
                                proposedAction = if (canPatch) {
                                    "Clear bit 0x2000 from v$flagReg before addFlags() (preserves all other window flags)"
                                } else {
                                    "Reported only — unrelated addFlags() preserved"
                                },
                                inLifecycleOrDialog = isLifecycleMethod,
                            )
                        )
                        if (canPatch) {
                            editTargets.add(
                                BytecodeEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    methodName = method.name,
                                    instructionIndex = index,
                                    category = ProtectionCategory.WINDOW_ADD_FLAGS,
                                    kind = EditKind.ClearFlagSecureBit(flagReg, null, 0),
                                    detail = "Window.addFlags()",
                                )
                            )
                        }
                        continue
                    }

                    // SurfaceView.setSecure(boolean)
                    if (def == SURFACE_VIEW_DESCRIPTOR && name == "setSecure" && ref.parameterTypes.size == 1) {
                        val thisReg = getArgRegister(insn, 0)
                        val secReg = getArgRegister(insn, 1) ?: continue
                        val constHit = backtrackIntLiteral(instructions, index, secReg, 10)
                        if (constHit != null && constHit.value == 0 && config.preserveAppFunctionality) {
                            continue // Already calling setSecure(false).
                        }
                        val wantPatch = config.enableScreenshotBypass || config.enableScreenRecordingBypass
                        val canPatch = wantPatch && secReg in 0..15 && secReg != thisReg
                        findings.add(
                            ScreenshotFinding(
                                category = ProtectionCategory.SURFACE_VIEW_SECURE,
                                status = if (canPatch) BypassStatus.BYPASSABLE else BypassStatus.PARTIAL,
                                classType = type,
                                methodName = method.name,
                                instructionIndex = index,
                                detail = if (constHit != null) "SurfaceView.setSecure(${constHit.value != 0})" else "SurfaceView.setSecure(dynamic)",
                                proposedAction = if (canPatch) "Force argument v$secReg = false (0) before invoke" else "Reported only",
                                inLifecycleOrDialog = isLifecycleMethod,
                            )
                        )
                        if (canPatch) {
                            editTargets.add(
                                BytecodeEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    methodName = method.name,
                                    instructionIndex = index,
                                    category = ProtectionCategory.SURFACE_VIEW_SECURE,
                                    kind = EditKind.ForceBooleanArg(secReg, 0),
                                    detail = "SurfaceView.setSecure(false)",
                                )
                            )
                        }
                        continue
                    }

                    // Activity.setRecentsScreenshotEnabled(boolean) (Android 13+)
                    if (def == ACTIVITY_DESCRIPTOR && name == "setRecentsScreenshotEnabled" && ref.parameterTypes.size == 1) {
                        val thisReg = getArgRegister(insn, 0)
                        val enabledReg = getArgRegister(insn, 1) ?: continue
                        val constHit = backtrackIntLiteral(instructions, index, enabledReg, 10)
                        if (constHit != null && constHit.value != 0) continue
                        val canPatch = config.enableScreenshotBypass && enabledReg in 0..15 && enabledReg != thisReg
                        findings.add(
                            ScreenshotFinding(
                                category = ProtectionCategory.RECENTS_SCREENSHOT,
                                status = if (canPatch) BypassStatus.BYPASSABLE else BypassStatus.PARTIAL,
                                classType = type,
                                methodName = method.name,
                                instructionIndex = index,
                                detail = "Activity.setRecentsScreenshotEnabled(false)",
                                proposedAction = if (canPatch) "Force argument v$enabledReg = true (1)" else "Reported only",
                                inLifecycleOrDialog = isLifecycleMethod,
                            )
                        )
                        if (canPatch) {
                            editTargets.add(
                                BytecodeEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    methodName = method.name,
                                    instructionIndex = index,
                                    category = ProtectionCategory.RECENTS_SCREENSHOT,
                                    kind = EditKind.ForceBooleanArg(enabledReg, 1),
                                    detail = "Activity.setRecentsScreenshotEnabled(true)",
                                )
                            )
                        }
                        continue
                    }

                    // Activity.registerScreenCaptureCallback / unregisterScreenCaptureCallback (Android 14 / API 34+)
                    if (def == ACTIVITY_DESCRIPTOR &&
                        (name == "registerScreenCaptureCallback" || name == "unregisterScreenCaptureCallback")
                    ) {
                        val canPatch = config.enableScreenshotBypass
                        findings.add(
                            ScreenshotFinding(
                                category = ProtectionCategory.SCREEN_CAPTURE_CALLBACK,
                                status = if (canPatch) BypassStatus.BYPASSABLE else BypassStatus.PARTIAL,
                                classType = type,
                                methodName = method.name,
                                instructionIndex = index,
                                detail = "Activity.$name() [API 34+]",
                                proposedAction = if (canPatch) "Neutralize callback call with NOP" else "Reported only",
                                inLifecycleOrDialog = isLifecycleMethod,
                            )
                        )
                        if (canPatch) {
                            editTargets.add(
                                BytecodeEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    methodName = method.name,
                                    instructionIndex = index,
                                    category = ProtectionCategory.SCREEN_CAPTURE_CALLBACK,
                                    kind = EditKind.NeutralizeCallback(null),
                                    detail = "Activity.$name()",
                                )
                            )
                        }
                        continue
                    }

                    // WindowManager.addScreenRecordingCallback / removeScreenRecordingCallback (Android 15 / API 35+)
                    if (def == WINDOW_MANAGER_DESCRIPTOR &&
                        (name == "addScreenRecordingCallback" || name == "removeScreenRecordingCallback")
                    ) {
                        val isAdd = name == "addScreenRecordingCallback"
                        val nextIdx = if (isAdd) (index + 1).takeIf { it < instructions.size } else null
                        val moveResultIdx = nextIdx?.takeIf {
                            val next = instructions[it]
                            next.opcode == Opcode.MOVE_RESULT && next is OneRegisterInstruction && next.registerA in 0..15
                        }
                        val canPatch = config.enableScreenRecordingBypass &&
                            (!isAdd || nextIdx == null || instructions[nextIdx].opcode != Opcode.MOVE_RESULT || moveResultIdx != null)
                        findings.add(
                            ScreenshotFinding(
                                category = ProtectionCategory.SCREEN_RECORDING_CALLBACK,
                                status = if (canPatch) BypassStatus.BYPASSABLE else BypassStatus.PARTIAL,
                                classType = type,
                                methodName = method.name,
                                instructionIndex = index,
                                detail = "WindowManager.$name() [API 35+]",
                                proposedAction = if (canPatch) {
                                    if (isAdd) "Neutralize registration and return NOT_VISIBLE (0)" else "Neutralize callback removal with NOP"
                                } else {
                                    "Reported only"
                                },
                                inLifecycleOrDialog = isLifecycleMethod,
                            )
                        )
                        if (canPatch) {
                            editTargets.add(
                                BytecodeEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    methodName = method.name,
                                    instructionIndex = index,
                                    category = ProtectionCategory.SCREEN_RECORDING_CALLBACK,
                                    kind = EditKind.NeutralizeCallback(moveResultIdx),
                                    detail = "WindowManager.$name()",
                                )
                            )
                        }
                    }
                }
            }
        }

        return ScreenshotAnalysisReport(
            packageName = packageName,
            scannedClasses = scanned,
            skippedFrameworkClasses = skipped,
            findings = findings,
            editTargets = editTargets,
            lifecycleClassesWithFlags = lifecycleClassesWithFlags,
        )
    }

    private data class LiteralHit(val index: Int, val value: Int)

    private fun backtrackIntLiteral(
        instructions: List<Instruction>,
        beforeIndex: Int,
        targetReg: Int,
        maxLookback: Int,
    ): LiteralHit? {
        val start = (beforeIndex - 1).coerceAtLeast(0)
        val stop = (beforeIndex - maxLookback).coerceAtLeast(0)
        for (i in start downTo stop) {
            val insn = instructions[i]
            if (insn is OneRegisterInstruction && insn.registerA == targetReg) {
                if (insn is NarrowLiteralInstruction) {
                    return LiteralHit(i, insn.narrowLiteral)
                }
                return null
            }
        }
        return null
    }

    private fun hasControlFlowBetween(
        instructions: List<Instruction>,
        fromIndex: Int,
        toIndex: Int,
    ): Boolean {
        for (i in (fromIndex + 1) until toIndex) {
            when (instructions[i].opcode) {
                Opcode.GOTO, Opcode.GOTO_16, Opcode.GOTO_32,
                Opcode.IF_EQ, Opcode.IF_NE, Opcode.IF_LT, Opcode.IF_GE, Opcode.IF_GT, Opcode.IF_LE,
                Opcode.IF_EQZ, Opcode.IF_NEZ, Opcode.IF_LTZ, Opcode.IF_GEZ, Opcode.IF_GTZ, Opcode.IF_LEZ ->
                    return true
                else -> Unit
            }
        }
        return false
    }

    private fun methodHasFlagSecureLiteral(instructions: List<Instruction>): Boolean =
        instructions.any { insn ->
            insn is NarrowLiteralInstruction && (insn.narrowLiteral and FLAG_SECURE) != 0 && insn.narrowLiteral >= FLAG_SECURE
        }

    private fun getArgRegister(insn: Instruction, argIndex: Int): Int? = when (insn) {
        is Instruction35c -> when (argIndex) {
            0 -> if (insn.registerCount > 0) insn.registerC else null
            1 -> if (insn.registerCount > 1) insn.registerD else null
            2 -> if (insn.registerCount > 2) insn.registerE else null
            3 -> if (insn.registerCount > 3) insn.registerF else null
            4 -> if (insn.registerCount > 4) insn.registerG else null
            else -> null
        }
        is Instruction3rc -> if (argIndex in 0 until insn.registerCount) insn.startRegister + argIndex else null
        else -> null
    }

    private fun isLifecycleOrDialogClass(classDef: ClassDef): Boolean {
        if (classDef.superclass in LIFECYCLE_MARKERS) return true
        return classDef.interfaces.any { it in LIFECYCLE_MARKERS }
    }

    private fun isObserverClass(classDef: ClassDef): Boolean =
        classDef.superclass == "Landroid/database/ContentObserver;" ||
            classDef.superclass == "Landroid/os/FileObserver;"

    internal fun buildSignature(method: Method): String =
        "${method.name}(${method.parameterTypes.joinToString("")})${method.returnType}"
}
