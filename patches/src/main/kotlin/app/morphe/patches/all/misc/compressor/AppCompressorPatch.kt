package app.morphe.patches.all.misc.compressor

import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.deleteResource
import app.morphe.patcher.patch.mutableClassDefBy
import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.removeClasses
import app.morphe.patcher.patch.resourceFile
import app.morphe.patcher.patch.stringOption
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import java.io.File
import java.util.logging.Logger

private val ALL_ABIS = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86", "mips", "mips64")

private val DEBUG_TEST_PREFIXES = listOf(
    "Ljunit/",
    "Lorg/junit/",
    "Lorg/hamcrest/",
    "Lorg/mockito/",
    "Lorg/robolectric/",
    "Lcom/squareup/leakcanary/",
    "Lleakcanary/",
    "Lcom/facebook/flipper/",
    "Lcom/facebook/stetho/",
)

private val SAFE_ROOT_JUNK_FILES = setOf(
    "DebugProbesKt.bin",
    "kotlin-tooling-metadata.json",
    "LICENSE",
    "LICENSE.txt",
    "LICENSE.md",
    "NOTICE",
    "NOTICE.txt",
    "NOTICE.md",
    "README",
    "README.md",
    "CHANGELOG.md",
    "RELEASE-NOTES.txt",
)

private val SAFE_META_INF_EXACT = setOf(
    "DEPENDENCIES",
    "INDEX.LIST",
    "LICENSE",
    "LICENSE.txt",
    "LICENSE.md",
    "NOTICE",
    "NOTICE.txt",
    "NOTICE.md",
    "README.md",
    "CHANGELOG.md",
    "COPYRIGHT",
    "AUTHORS",
    "KEYS",
)

private val SAFE_META_INF_DIRS = listOf(
    "maven",
    "versions",
    "proguard",
    "com.android.tools",
    "native-image",
)

// Android resource qualifier: values-<lang> or values-<lang>-r<REGION> or values-b+<lang>...
private val LOCALE_VALUES_DIR_REGEX = Regex("^values-([a-z]{2,3})(-r[A-Z]{2})?$")
private val BCP47_VALUES_DIR_REGEX = Regex("^values-b\\+([a-z]{2,3})(?:\\+.+)?$")

@Suppress("unused")
val appCompressorPatch = patch(
    name = "App Compressor",
    description = "Safely reduces APK size by stripping unused CPU native libraries (lib/<abi>), META-INF/debug clutter, unreferenced test/debug DEX libraries, optional extra locale strings, and optional Log.v/Log.d calls.",
    default = false,
) {
    category("Optimization & Size")

    val stripAbisOption = booleanOption(
        key = "stripUnusedAbis",
        default = true,
        title = "Strip unused native CPU libraries",
        description = "Removes native .so libraries for unused CPU architectures (often saves 20–80 MB). Safely skipped if the target ABI has no libraries in the APK.",
        required = false,
    )

    val keepAbiOption = stringOption(
        key = "keepAbi",
        default = "arm64-v8a",
        values = linkedMapOf(
            "arm64-v8a (Modern 64-bit phones — smallest)" to "arm64-v8a",
            "armeabi-v7a (Older 32-bit phones)" to "armeabi-v7a",
            "arm64-v8a + armeabi-v7a (All ARM devices)" to "keep_arm",
            "x86_64 (64-bit emulators / Chromebooks)" to "x86_64",
            "x86 (32-bit emulators)" to "x86",
            "Keep all ABIs" to "keep_all",
        ),
        title = "CPU architecture(s) to keep",
        description = "Select which native library ABI(s) to retain in lib/.",
        required = true,
        validator = { it in setOf("arm64-v8a", "armeabi-v7a", "keep_arm", "x86_64", "x86", "keep_all") },
    )

    val stripMetaJunkOption = booleanOption(
        key = "stripMetadataJunk",
        default = true,
        title = "Remove META-INF & debug/doc clutter",
        description = "Deletes DebugProbesKt.bin, kotlin-tooling-metadata.json, maven/proguard/versions metadata, LICENSE/NOTICE/README files, and *.kotlin_module/*.version entries while preserving MANIFEST.MF, signatures, and META-INF/services/.",
        required = false,
    )

    val removeDebugClassesOption = booleanOption(
        key = "removeDebugAndTestClasses",
        default = true,
        title = "Remove unreferenced test/debug DEX libraries",
        description = "Removes bundled JUnit/Hamcrest/Mockito/Robolectric/LeakCanary/Flipper/Stetho classes ONLY if no other class in the APK references them.",
        required = false,
    )

    val stripDebugLogsOption = booleanOption(
        key = "stripDebugLogs",
        default = false,
        title = "Neutralize Log.v / Log.d calls",
        description = "Optional. Neutralizes verbose/debug Android Log.v() and Log.d() invocations cleanly with NOP (keeps Log.i/w/e intact).",
        required = false,
    )

    val stripExtraLocalesOption = booleanOption(
        key = "stripExtraLocales",
        default = false,
        title = "Remove unused locale string resources",
        description = "Optional. Deletes res/values-<lang>/strings.xml files not listed in Languages to keep.",
        required = false,
    )

    val keepLocalesOption = stringOption(
        key = "keepLocales",
        default = "en",
        title = "Languages to keep (comma-separated)",
        description = "ISO 639-1 language codes to keep when Remove unused locale string resources is enabled (e.g. en,hi,es,ja). Default res/values/ is always kept.",
        required = false,
    )

    execute {
        val logger = Logger.getLogger("AppCompressor")
        var filesRemoved = 0
        var bytesSaved = 0L
        var classesRemoved = 0
        var logsNeutralized = 0

        // 1. Strip unused native CPU libraries (lib/<abi>/*.so).
        val keepMode = keepAbiOption.value ?: "arm64-v8a"
        if (stripAbisOption.value != false && keepMode != "keep_all") {
            val keepSet = when (keepMode) {
                "keep_arm" -> setOf("arm64-v8a", "armeabi-v7a")
                else -> setOf(keepMode)
            }
            val presentAbis = ALL_ABIS.filter { abi ->
                val dir = runCatching { resourceFile("lib/$abi") }.getOrNull()
                dir != null && dir.exists() && dir.isDirectory && !dir.list().isNullOrEmpty()
            }
            val hasTargetAbi = presentAbis.any { it in keepSet }
            if (hasTargetAbi) {
                for (abi in presentAbis) {
                    if (abi in keepSet) continue
                    val dir = resourceFile("lib/$abi")
                    val files = dir.listFiles().orEmpty()
                    for (f in files) {
                        val size = if (f.isFile) f.length() else 0L
                        val relPath = "lib/$abi/${f.name}"
                        runCatching {
                            deleteResource(relPath)
                            filesRemoved++
                            bytesSaved += size
                        }
                    }
                    logger.info("Stripped native ABI lib/$abi (${files.size} file(s)).")
                }
            } else if (presentAbis.isNotEmpty()) {
                logger.warning(
                    "Skipping ABI strip: requested $keepSet not present in APK (found: $presentAbis)."
                )
            }
        }

        // 2. Remove safe META-INF/ and root debug/doc junk.
        if (stripMetaJunkOption.value != false) {
            for (name in SAFE_ROOT_JUNK_FILES) {
                val f = runCatching { resourceFile(name) }.getOrNull() ?: continue
                if (f.exists() && f.isFile) {
                    val sz = f.length()
                    runCatching {
                        deleteResource(name)
                        filesRemoved++
                        bytesSaved += sz
                    }
                }
            }

            val metaDir = runCatching { resourceFile("META-INF") }.getOrNull()
            if (metaDir != null && metaDir.exists() && metaDir.isDirectory) {
                // Exact junk files & safe extensions directly in META-INF/
                for (entry in metaDir.listFiles().orEmpty()) {
                    val name = entry.name
                    if (entry.isFile) {
                        val isProtected = name.equals("MANIFEST.MF", ignoreCase = true) ||
                            name.endsWith(".SF", ignoreCase = true) ||
                            name.endsWith(".RSA", ignoreCase = true) ||
                            name.endsWith(".DSA", ignoreCase = true) ||
                            name.endsWith(".EC", ignoreCase = true)
                        if (isProtected) continue

                        val isJunk = name in SAFE_META_INF_EXACT ||
                            name.endsWith(".kotlin_module", ignoreCase = true) ||
                            name.endsWith(".version", ignoreCase = true) ||
                            name.endsWith(".kotlin_builtins", ignoreCase = true) ||
                            name.startsWith("LICENSE", ignoreCase = true) ||
                            name.startsWith("NOTICE", ignoreCase = true)
                        if (isJunk) {
                            val sz = entry.length()
                            runCatching {
                                deleteResource("META-INF/$name")
                                filesRemoved++
                                bytesSaved += sz
                            }
                        }
                    } else if (entry.isDirectory && name in SAFE_META_INF_DIRS) {
                        // Never touch META-INF/services/ (required by ServiceLoader / Coroutines).
                        val res = deleteSubtree(entry, "META-INF/$name")
                        filesRemoved += res.first
                        bytesSaved += res.second
                    }
                }
            }
        }

        // 3. Optional extra locale strings cleanup.
        if (stripExtraLocalesOption.value == true) {
            val keepLangs = keepLocalesOption.value
                .orEmpty()
                .split(",", ";", " ")
                .map { it.trim().lowercase() }
                .filter { it.isNotEmpty() }
                .toSet()
                .ifEmpty { setOf("en") }

            val resDir = runCatching { resourceFile("res") }.getOrNull()
            if (resDir != null && resDir.exists() && resDir.isDirectory) {
                for (sub in resDir.listFiles().orEmpty()) {
                    if (!sub.isDirectory) continue
                    val dirName = sub.name
                    val lang = LOCALE_VALUES_DIR_REGEX.matchEntire(dirName)?.groupValues?.get(1)
                        ?: BCP47_VALUES_DIR_REGEX.matchEntire(dirName)?.groupValues?.get(1)
                        ?: continue
                    if (lang.lowercase() in keepLangs) continue
                    val stringsFile = File(sub, "strings.xml")
                    if (stringsFile.exists() && stringsFile.isFile) {
                        val sz = stringsFile.length()
                        runCatching {
                            deleteResource("res/$dirName/strings.xml")
                            filesRemoved++
                            bytesSaved += sz
                        }
                    }
                }
            }
        }

        // 4. Remove strictly unreferenced test/debug DEX packages.
        if (removeDebugClassesOption.value != false) {
            val candidateTypes = HashSet<String>()
            val referencedByNonCandidate = HashSet<String>()

            classDefForEach { cls ->
                val isCandidate = DEBUG_TEST_PREFIXES.any { cls.type.startsWith(it) }
                if (isCandidate) {
                    candidateTypes.add(cls.type)
                }
            }

            if (candidateTypes.isNotEmpty()) {
                classDefForEach { cls ->
                    if (cls.type in candidateTypes) return@classDefForEach
                    if (cls.superclass in candidateTypes) referencedByNonCandidate.add(cls.superclass!!)
                    for (iface in cls.interfaces) {
                        if (iface in candidateTypes) referencedByNonCandidate.add(iface)
                    }
                    for (m in cls.methods) {
                        val impl = m.implementation ?: continue
                        for (insn in impl.instructions) {
                            if (insn !is ReferenceInstruction) continue
                            val refType = when (val r = insn.reference) {
                                is MethodReference -> r.definingClass
                                is FieldReference -> r.definingClass
                                is TypeReference -> r.type
                                else -> null
                            }
                            if (refType != null && refType in candidateTypes) {
                                referencedByNonCandidate.add(refType)
                            }
                        }
                    }
                }

                // Only remove whole prefixes that have zero external references.
                val safePrefixes = DEBUG_TEST_PREFIXES.filter { prefix ->
                    val prefixPresent = candidateTypes.any { it.startsWith(prefix) }
                    val prefixReferenced = referencedByNonCandidate.any { it.startsWith(prefix) }
                    prefixPresent && !prefixReferenced
                }
                if (safePrefixes.isNotEmpty()) {
                    val toRemove = candidateTypes.filter { t -> safePrefixes.any { t.startsWith(it) } }.toSet()
                    removeClasses(toRemove)
                    classesRemoved = toRemove.size
                    logger.info("Removed $classesRemoved unreferenced debug/test class(es) from prefixes: $safePrefixes")
                }
            }
        }

        // 5. Optional Log.v / Log.d neutralization.
        if (stripDebugLogsOption.value == true) {
            val targets = ArrayList<ClassDef>()
            classDefForEach { cls ->
                if (cls.type.startsWith("Ljava/") || cls.type.startsWith("Lkotlin/") || cls.type.startsWith("Landroidx/")) {
                    return@classDefForEach
                }
                val hasDebugLog = cls.methods.any { m ->
                    val impl = m.implementation ?: return@any false
                    impl.instructions.any { insn -> isDebugLogInvoke(insn) }
                }
                if (hasDebugLog) targets.add(cls)
            }

            for (cls in targets) {
                val mutable = mutableClassDefBy(cls)
                for (method in mutable.methods) {
                    val impl = method.implementation ?: continue
                    val insns = impl.instructions
                    for (i in insns.indices) {
                        if (!isDebugLogInvoke(insns[i])) continue
                        val nextIdx = i + 1
                        if (nextIdx < insns.size) {
                            val next = insns[nextIdx]
                            if (next.opcode == Opcode.MOVE_RESULT && next is OneRegisterInstruction) {
                                if (next.registerA !in 0..15) continue
                                impl.replaceInstruction(nextIdx, BuilderInstruction11n(Opcode.CONST_4, next.registerA, 0))
                            }
                        }
                        impl.replaceInstruction(i, BuilderInstruction10x(Opcode.NOP))
                        logsNeutralized++
                    }
                }
            }
        }

        val mb = bytesSaved / (1024.0 * 1024.0)
        logger.info(
            "================================================================\n" +
                " App Compressor — Summary\n" +
                "================================================================\n" +
                " Files removed              : $filesRemoved\n" +
                " Raw size removed           : ${"%.2f".format(mb)} MB ($bytesSaved bytes)\n" +
                " Debug/test classes removed : $classesRemoved\n" +
                " Log.v/Log.d neutralized    : $logsNeutralized\n" +
                "================================================================"
        )
    }
}

private fun deleteSubtree(dir: File, relPrefix: String): Pair<Int, Long> {
    var count = 0
    var bytes = 0L
    for (child in dir.listFiles().orEmpty()) {
        val childRel = "$relPrefix/${child.name}"
        if (child.isDirectory) {
            val sub = deleteSubtree(child, childRel)
            count += sub.first
            bytes += sub.second
        } else if (child.isFile) {
            val sz = child.length()
            runCatching {
                deleteResource(childRel)
                count++
                bytes += sz
            }
        }
    }
    return count to bytes
}

private fun isDebugLogInvoke(insn: com.android.tools.smali.dexlib2.iface.instruction.Instruction): Boolean {
    if (insn.opcode != Opcode.INVOKE_STATIC && insn.opcode != Opcode.INVOKE_STATIC_RANGE) return false
    val mr = (insn as? ReferenceInstruction)?.reference as? MethodReference ?: return false
    return mr.definingClass == "Landroid/util/Log;" && (mr.name == "v" || mr.name == "d") && mr.returnType == "I"
}
