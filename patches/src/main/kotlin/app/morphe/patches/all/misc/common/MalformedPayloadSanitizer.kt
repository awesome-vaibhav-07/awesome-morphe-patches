package app.morphe.patches.all.misc.common

import app.morphe.patcher.util.proxy.mutableTypes.MutableClass
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod
import com.android.tools.smali.dexlib2.HiddenApiRestriction
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.base.reference.BaseMethodReference
import com.android.tools.smali.dexlib2.iface.Annotation
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.MethodParameter
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.debug.DebugItem
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x

/**
 * Handles obfuscated/anti-tamper malformed Dalvik ARRAY_PAYLOAD instructions
 * (e.g. elementWidth=13 injected into dead code to crash dexlib2/baksmali).
 *
 * Only replaces malformed payloads that are provably unreachable by any
 * FILL_ARRAY_DATA instruction, replacing each payload with the exact same
 * number of 1-unit NOP instructions so all branch, switch, and try/catch
 * code-unit addresses stay byte-for-byte identical.
 */
object MalformedPayloadSanitizer {
    private val VALID_ELEMENT_WIDTHS = setOf(1, 2, 4, 8)
    private const val MAX_DEAD_PAYLOAD_CODE_UNITS = 4096

    data class PayloadScanResult(
        val hasMalformed: Boolean,
        val canSanitizeDeadOnly: Boolean,
        val invalidWidths: List<Int>,
    )

    data class SanitizedResult(
        val mutableMethod: MutableMethod,
        val indexMap: Map<Int, Int>,
    )

    fun inspect(insns: List<Instruction>): PayloadScanResult {
        var hasMalformed = false
        val badWidths = ArrayList<Int>()
        val fillArrayTargets = HashSet<Int>()

        var addr = 0
        for (insn in insns) {
            if (insn.opcode == Opcode.FILL_ARRAY_DATA && insn is OffsetInstruction) {
                fillArrayTargets.add(addr + insn.codeOffset)
            }
            val cu = runCatching { insn.codeUnits }.getOrElse {
                return PayloadScanResult(hasMalformed = true, canSanitizeDeadOnly = false, invalidWidths = listOf(-1))
            }
            addr += cu
        }

        var canSanitize = true
        addr = 0
        for (insn in insns) {
            val cu = runCatching { insn.codeUnits }.getOrElse {
                return PayloadScanResult(hasMalformed = true, canSanitizeDeadOnly = false, invalidWidths = listOf(-1))
            }
            if (insn.opcode == Opcode.ARRAY_PAYLOAD) {
                val width = runCatching { (insn as? ArrayPayload)?.elementWidth }.getOrNull()
                if (width == null || width !in VALID_ELEMENT_WIDTHS) {
                    hasMalformed = true
                    badWidths.add(width ?: -1)
                    if (addr in fillArrayTargets || cu !in 1..MAX_DEAD_PAYLOAD_CODE_UNITS) {
                        canSanitize = false
                    }
                }
            }
            addr += cu
        }

        return PayloadScanResult(
            hasMalformed = hasMalformed,
            canSanitizeDeadOnly = hasMalformed && canSanitize,
            invalidWidths = badWidths,
        )
    }

    /**
     * Builds a sanitized [MutableMethod] for [origMethod] by replacing every unreachable
     * malformed ARRAY_PAYLOAD with exact-length NOP padding, returning both the mutable
     * method and an original-to-sanitized instruction index map.
     *
     * Returns null if any malformed payload is referenced by FILL_ARRAY_DATA or cannot
     * be safely padded.
     */
    fun buildSanitizedMethod(origMethod: Method): SanitizedResult? {
        val origImpl = origMethod.implementation ?: return null
        val origInsns = runCatching { origImpl.instructions.toList() }.getOrElse { return null }

        val fillArrayTargets = HashSet<Int>()
        var addr = 0
        for (insn in origInsns) {
            if (insn.opcode == Opcode.FILL_ARRAY_DATA && insn is OffsetInstruction) {
                fillArrayTargets.add(addr + insn.codeOffset)
            }
            val cu = runCatching { insn.codeUnits }.getOrElse { return null }
            addr += cu
        }

        val sanitizedInsns = ArrayList<Instruction>(origInsns.size)
        val indexMap = HashMap<Int, Int>(origInsns.size)
        var modifiedAny = false
        addr = 0

        for (origIdx in origInsns.indices) {
            val insn = origInsns[origIdx]
            val cu = runCatching { insn.codeUnits }.getOrElse { return null }

            if (insn.opcode == Opcode.ARRAY_PAYLOAD) {
                val width = runCatching { (insn as? ArrayPayload)?.elementWidth }.getOrNull()
                if (width == null || width !in VALID_ELEMENT_WIDTHS) {
                    if (addr in fillArrayTargets || cu !in 1..MAX_DEAD_PAYLOAD_CODE_UNITS) {
                        return null
                    }
                    indexMap[origIdx] = sanitizedInsns.size
                    repeat(cu) {
                        sanitizedInsns.add(ImmutableInstruction10x(Opcode.NOP))
                    }
                    modifiedAny = true
                    addr += cu
                    continue
                }
            }

            indexMap[origIdx] = sanitizedInsns.size
            sanitizedInsns.add(insn)
            addr += cu
        }

        if (!modifiedAny) return null

        val sanitizedImpl = object : MethodImplementation {
            override fun getRegisterCount(): Int = origImpl.registerCount
            override fun getInstructions(): Iterable<Instruction> = sanitizedInsns
            override fun getTryBlocks(): List<out TryBlock<out com.android.tools.smali.dexlib2.iface.ExceptionHandler>> =
                origImpl.tryBlocks
            override fun getDebugItems(): Iterable<DebugItem> = origImpl.debugItems
        }

        val sanitizedMethod = object : BaseMethodReference(), Method {
            override fun getDefiningClass(): String = origMethod.definingClass
            override fun getName(): String = origMethod.name
            override fun getParameterTypes(): List<CharSequence> = origMethod.parameterTypes
            override fun getReturnType(): String = origMethod.returnType
            override fun getAccessFlags(): Int = origMethod.accessFlags
            override fun getAnnotations(): Set<out Annotation> = origMethod.annotations
            override fun getParameters(): List<out MethodParameter> = origMethod.parameters
            override fun getHiddenApiRestrictions(): Set<HiddenApiRestriction> = origMethod.hiddenApiRestrictions
            override fun getImplementation(): MethodImplementation = sanitizedImpl
        }

        val mutable = MutableMethod(sanitizedMethod)
        // Force eager creation inside caller's runCatching so failures surface immediately.
        mutable.implementation ?: return null
        return SanitizedResult(mutable, indexMap)
    }

    /**
     * Replaces the existing [MutableMethod] entry in [mutableClass] matching [sig]
     * with [replacement] before direct/virtual method snapshots are materialized.
     */
    fun replaceMethod(mutableClass: MutableClass, replacement: MutableMethod, oldSignature: String): Boolean {
        val iterator = mutableClass.methods.iterator()
        while (iterator.hasNext()) {
            val m = iterator.next()
            val sig = "${m.name}(${m.parameterTypes.joinToString("")})${m.returnType}"
            if (sig == oldSignature) {
                iterator.remove()
                return mutableClass.methods.add(replacement)
            }
        }
        return false
    }
}
