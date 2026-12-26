package app.morphe.patches.all.misc.screenshot

import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.mutableClassDefBy
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22s
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31i
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import java.util.logging.Logger

/**
 * Applies targeted, register-safe Dalvik bytecode edits to disable screenshot
 * and screen-recording restrictions while preserving unrelated window flags and code.
 */
object ScreenshotBytecodePatcher {
    private const val CLEAR_FLAG_SECURE_MASK = ScreenshotAnalyzer.FLAG_SECURE.inv() // -8193 (-0x2001)

    fun apply(report: ScreenshotAnalysisReport, logger: Logger): ScreenshotPatchResult {
        if (report.editTargets.isEmpty()) return ScreenshotPatchResult()

        val targetsByClass = report.editTargets.groupBy { it.classType }
        val classDefs = ArrayList<ClassDef>()
        classDefForEach { def ->
            if (def.type in targetsByClass) classDefs.add(def)
        }

        var setFlagsCount = 0
        var addFlagsCount = 0
        var layoutParamsCount = 0
        var surfaceViewCount = 0
        var recentsCount = 0
        var captureCbCount = 0
        var recordingCbCount = 0
        var skipped = 0
        var verified = 0
        var failedVerify = 0
        val modifiedClasses = HashSet<String>()

        for (classDef in classDefs) {
            val mutableClass = mutableClassDefBy(classDef)
            val classTargets = targetsByClass[classDef.type].orEmpty().groupBy { it.methodSignature }

            for (method in mutableClass.methods) {
                val sig = ScreenshotAnalyzer.buildSignature(method)
                val edits = classTargets[sig] ?: continue
                val impl = method.implementation ?: continue

                // Apply in descending instruction order so indices remain valid during edits.
                val sorted = edits.sortedByDescending { it.instructionIndex }
                var methodModified = false

                for (edit in sorted) {
                    val idx = edit.instructionIndex
                    if (idx !in 0 until impl.instructions.size) {
                        skipped++
                        continue
                    }

                    val applied = when (val kind = edit.kind) {
                        is EditKind.ClearFlagSecureBit -> {
                            val litIdx = kind.literalOptimizedIndex
                            if (litIdx != null && litIdx in 0 until impl.instructions.size) {
                                val litInsn = impl.instructions[litIdx]
                                val reg = (litInsn as? OneRegisterInstruction)?.registerA
                                if (reg != null) {
                                    replaceIntConstant(impl, litIdx, reg, kind.newLiteral)
                                    val check = impl.instructions[litIdx]
                                    if (check.opcode == Opcode.CONST_4 || check.opcode == Opcode.CONST_16 || check.opcode == Opcode.CONST) {
                                        verified++
                                    } else {
                                        failedVerify++
                                    }
                                    true
                                } else {
                                    false
                                }
                            } else if (kind.flagReg in 0..15) {
                                // Clear bit 0x2000 right before invoke/iput, keeping every other flag bit untouched.
                                impl.addInstruction(
                                    idx,
                                    BuilderInstruction22s(
                                        Opcode.AND_INT_LIT16,
                                        kind.flagReg,
                                        kind.flagReg,
                                        CLEAR_FLAG_SECURE_MASK,
                                    ),
                                )
                                if (impl.instructions[idx].opcode == Opcode.AND_INT_LIT16) verified++ else failedVerify++
                                true
                            } else {
                                false
                            }
                        }

                        is EditKind.ForceBooleanArg -> {
                            if (kind.argReg in 0..15) {
                                impl.addInstruction(
                                    idx,
                                    BuilderInstruction11n(
                                        Opcode.CONST_4,
                                        kind.argReg,
                                        if (kind.targetValue != 0) 1 else 0,
                                    ),
                                )
                                if (impl.instructions[idx].opcode == Opcode.CONST_4) verified++ else failedVerify++
                                true
                            } else {
                                false
                            }
                        }

                        is EditKind.NeutralizeCallback -> {
                            impl.replaceInstruction(idx, BuilderInstruction10x(Opcode.NOP))
                            val mrIdx = kind.moveResultIndex
                            if (mrIdx != null && mrIdx in 0 until impl.instructions.size) {
                                val mr = impl.instructions[mrIdx]
                                if (mr.opcode == Opcode.MOVE_RESULT && mr is OneRegisterInstruction && mr.registerA in 0..15) {
                                    impl.replaceInstruction(mrIdx, BuilderInstruction11n(Opcode.CONST_4, mr.registerA, 0))
                                }
                            }
                            if (impl.instructions[idx].opcode == Opcode.NOP) verified++ else failedVerify++
                            true
                        }
                    }

                    if (applied) {
                        methodModified = true
                        when (edit.category) {
                            ProtectionCategory.WINDOW_SET_FLAGS -> setFlagsCount++
                            ProtectionCategory.WINDOW_ADD_FLAGS -> addFlagsCount++
                            ProtectionCategory.LAYOUT_PARAMS_FLAGS -> layoutParamsCount++
                            ProtectionCategory.SURFACE_VIEW_SECURE -> surfaceViewCount++
                            ProtectionCategory.RECENTS_SCREENSHOT -> recentsCount++
                            ProtectionCategory.SCREEN_CAPTURE_CALLBACK -> captureCbCount++
                            ProtectionCategory.SCREEN_RECORDING_CALLBACK -> recordingCbCount++
                            else -> Unit
                        }
                    } else {
                        skipped++
                    }
                }

                if (methodModified) modifiedClasses.add(classDef.type)
            }
        }

        val result = ScreenshotPatchResult(
            windowSetFlagsPatched = setFlagsCount,
            windowAddFlagsPatched = addFlagsCount,
            layoutParamsPatched = layoutParamsCount,
            surfaceViewPatched = surfaceViewCount,
            recentsScreenshotPatched = recentsCount,
            captureCallbacksNeutralized = captureCbCount,
            recordingCallbacksNeutralized = recordingCbCount,
            skippedTargets = skipped,
            modifiedClasses = modifiedClasses.size,
            verifiedEdits = verified,
            failedVerifications = failedVerify,
        )
        logger.info(
            "Screenshot/recording bypass complete: ${result.totalPatched} restriction(s) patched " +
                "across ${result.modifiedClasses} classes (verified=$verified, failedVerify=$failedVerify, skipped=$skipped)."
        )
        return result
    }

    private fun replaceIntConstant(
        impl: com.android.tools.smali.dexlib2.builder.MutableMethodImplementation,
        index: Int,
        reg: Int,
        newValue: Int,
    ) {
        val replacement = when {
            newValue in -8..7 && reg in 0..15 ->
                BuilderInstruction11n(Opcode.CONST_4, reg, newValue)
            newValue in Short.MIN_VALUE..Short.MAX_VALUE ->
                BuilderInstruction21s(Opcode.CONST_16, reg, newValue)
            else ->
                BuilderInstruction31i(Opcode.CONST, reg, newValue)
        }
        impl.replaceInstruction(index, replacement)
    }
}
