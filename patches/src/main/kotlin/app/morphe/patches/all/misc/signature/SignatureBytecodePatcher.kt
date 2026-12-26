package app.morphe.patches.all.misc.signature

import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.mutableClassDefBy
import app.morphe.patches.all.misc.common.MalformedPayloadSanitizer
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.BuilderInstruction
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31i
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import java.util.logging.Logger

/**
 * Applies self-contained, register-safe Dalvik compatibility edits planned by
 * [SignatureAnalyzer] without requiring an external runtime extension DEX.
 */
object SignatureBytecodePatcher {
    private const val BASE64_NO_WRAP = 2

    private val BASE64_DECODE_REF = ImmutableMethodReference(
        "Landroid/util/Base64;",
        "decode",
        listOf("Ljava/lang/String;", "I"),
        "[B",
    )

    fun apply(report: SignatureAnalysisReport, logger: Logger): SignaturePatchResult {
        if (report.editTargets.isEmpty()) return SignaturePatchResult()

        val targetsByClass = report.editTargets.groupBy { it.classType }
        val classDefs = ArrayList<ClassDef>()
        classDefForEach { def ->
            if (def.type in targetsByClass) classDefs.add(def)
        }

        var hashCodeCount = 0
        var toCharsCount = 0
        var toByteArrayCount = 0
        var base64EncodedCount = 0
        var multiSignerCount = 0
        var pastCertCount = 0
        var hasSigCertCount = 0
        var verified = 0
        var failedVerify = 0
        var skipped = 0
        val modifiedClasses = HashSet<String>()

        for (classDef in classDefs) {
            val origMethodsBySig = classDef.methods.associateBy { SignatureAnalyzer.buildSignature(it) }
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
                        SignatureAnalyzer.buildSignature(it) == sig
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

                // Apply in descending instruction order so indices stay stable.
                for (edit in edits.sortedByDescending { indexMap?.get(it.instructionIndex) ?: it.instructionIndex }) {
                    val idx = indexMap?.get(edit.instructionIndex) ?: edit.instructionIndex
                    if (idx !in 0 until impl.instructions.size) {
                        skipped++
                        continue
                    }

                    val applied = when (val kind = edit.kind) {
                        is SignatureEditKind.ReplaceIntResult -> {
                            val mrIdx = indexMap?.get(kind.moveResultIndex) ?: kind.moveResultIndex
                            if (mrIdx !in 0 until impl.instructions.size) {
                                false
                            } else {
                                val mr = impl.instructions[mrIdx]
                                val reg = (mr as? OneRegisterInstruction)?.registerA
                                if (mr.opcode == Opcode.MOVE_RESULT && reg != null && canEncodeIntConst(kind.value, reg)) {
                                    impl.replaceInstruction(mrIdx, makeIntConst(reg, kind.value))
                                    impl.replaceInstruction(idx, BuilderInstruction10x(Opcode.NOP))
                                    if (impl.instructions[idx].opcode == Opcode.NOP) verified++ else failedVerify++
                                    true
                                } else {
                                    false
                                }
                            }
                        }

                        is SignatureEditKind.ReplaceStringResult -> {
                            val mrIdx = indexMap?.get(kind.moveResultIndex) ?: kind.moveResultIndex
                            if (mrIdx !in 0 until impl.instructions.size) {
                                false
                            } else {
                                val mr = impl.instructions[mrIdx]
                                val reg = (mr as? OneRegisterInstruction)?.registerA
                                if (mr.opcode == Opcode.MOVE_RESULT_OBJECT && reg != null && reg in 0..255) {
                                    impl.replaceInstruction(
                                        mrIdx,
                                        BuilderInstruction21c(
                                            Opcode.CONST_STRING,
                                            reg,
                                            ImmutableStringReference(kind.value),
                                        ),
                                    )
                                    impl.replaceInstruction(idx, BuilderInstruction10x(Opcode.NOP))
                                    if (impl.instructions[idx].opcode == Opcode.NOP) verified++ else failedVerify++
                                    true
                                } else {
                                    false
                                }
                            }
                        }

                        is SignatureEditKind.ReplaceToByteArrayWithBase64Decode -> {
                            val mrIdx = indexMap?.get(kind.moveResultIndex) ?: kind.moveResultIndex
                            if (mrIdx !in 0 until impl.instructions.size ||
                                kind.targetReg !in 0..15 ||
                                kind.tempReg !in 0..15 ||
                                kind.tempReg == kind.targetReg
                            ) {
                                false
                            } else {
                                val mr = impl.instructions[mrIdx]
                                if (mr.opcode != Opcode.MOVE_RESULT_OBJECT) {
                                    false
                                } else {
                                    // Replace invoke-virtual {vSig}, Signature.toByteArray()[B with:
                                    //   const-string vTarget, "<b64NoWrap>"
                                    //   const/4 vTmp, 2 (Base64.NO_WRAP)
                                    //   invoke-static {vTarget, vTmp}, android.util.Base64.decode(String, int)[B
                                    // Keeping the original move-result-object vTarget immediately after.
                                    impl.replaceInstruction(
                                        idx,
                                        BuilderInstruction21c(
                                            Opcode.CONST_STRING,
                                            kind.targetReg,
                                            ImmutableStringReference(kind.base64NoWrap),
                                        ),
                                    )
                                    impl.addInstruction(
                                        idx + 1,
                                        BuilderInstruction11n(Opcode.CONST_4, kind.tempReg, BASE64_NO_WRAP),
                                    )
                                    impl.addInstruction(
                                        idx + 2,
                                        BuilderInstruction35c(
                                            Opcode.INVOKE_STATIC,
                                            2,
                                            kind.targetReg,
                                            kind.tempReg,
                                            0,
                                            0,
                                            0,
                                            BASE64_DECODE_REF,
                                        ),
                                    )
                                    if (impl.instructions[idx + 2].opcode == Opcode.INVOKE_STATIC) verified++ else failedVerify++
                                    true
                                }
                            }
                        }
                    }

                    if (applied) {
                        classTouched = true
                        when (edit.category) {
                            SignatureCategory.SIG_HASH_CODE -> hashCodeCount++
                            SignatureCategory.SIG_TO_CHARS_STRING -> toCharsCount++
                            SignatureCategory.SIG_TO_BYTE_ARRAY -> toByteArrayCount++
                            SignatureCategory.SIG_BASE64_ENCODED -> base64EncodedCount++
                            SignatureCategory.SIGNING_INFO_MULTI -> multiSignerCount++
                            SignatureCategory.SIGNING_INFO_HISTORY -> pastCertCount++
                            SignatureCategory.HAS_SIGNING_CERT -> hasSigCertCount++
                            else -> Unit
                        }
                    } else {
                        skipped++
                    }
                }

                if (classTouched) modifiedClasses.add(classDef.type)
            }
        }

        val result = SignaturePatchResult(
            hashCodePatched = hashCodeCount,
            toCharsStringPatched = toCharsCount,
            toByteArrayPatched = toByteArrayCount,
            base64EncodedPatched = base64EncodedCount,
            hasMultipleSignersPatched = multiSignerCount,
            hasPastCertificatesPatched = pastCertCount,
            hasSigningCertPatched = hasSigCertCount,
            modifiedClasses = modifiedClasses.size,
            verifiedEdits = verified,
            failedVerifications = failedVerify,
            skippedTargets = skipped,
        )
        logger.info(
            "Signature Verification Spoof complete: ${result.totalPatched} call site(s) updated " +
                "across ${result.modifiedClasses} class(es) (verified=$verified, failedVerify=$failedVerify, skipped=$skipped)."
        )
        return result
    }

    private fun canEncodeIntConst(value: Int, reg: Int): Boolean = when {
        value in -8..7 && reg in 0..15 -> true
        value in Short.MIN_VALUE..Short.MAX_VALUE && reg in 0..255 -> true
        reg in 0..255 -> true
        else -> false
    }

    private fun makeIntConst(reg: Int, value: Int): BuilderInstruction = when {
        value in -8..7 && reg in 0..15 ->
            BuilderInstruction11n(Opcode.CONST_4, reg, value)
        value in Short.MIN_VALUE..Short.MAX_VALUE ->
            BuilderInstruction21s(Opcode.CONST_16, reg, value)
        else ->
            BuilderInstruction31i(Opcode.CONST, reg, value)
    }
}
