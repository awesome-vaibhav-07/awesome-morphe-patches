package app.morphe.patches.all.misc.integrity

import app.morphe.patcher.apk.ApkSignatureScheme
import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.mutableClassDefBy
import app.morphe.patcher.patch.packageMetadata
import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.resourceXml
import app.morphe.patcher.patch.stringOption
import app.morphe.patcher.util.proxy.mutableTypes.encodedValue.MutableIntEncodedValue
import app.morphe.patcher.util.proxy.mutableTypes.encodedValue.MutableStringEncodedValue
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction3rc
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.value.ImmutableIntEncodedValue
import com.android.tools.smali.dexlib2.immutable.value.ImmutableStringEncodedValue
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.logging.Logger

private const val GUARD_DESCRIPTOR = "Lapp/morphe/integrity/IntegrityGuard;"
private const val GUARD_EXTENSION_PATH = "extensions/integrity_guard.mpe"

private val SHA256_HEX_REGEX = Regex("^[0-9a-fA-F]{64}$")
private val SEP_REGEX = Regex("[:\\s-]")

private val integrityGuardExtensionPatch = patch {
    extendWith(GUARD_EXTENSION_PATH)
    execute { }
}

private fun normalizeSha256(input: String?): String? {
    val cleaned = input?.replace(SEP_REGEX, "")?.trim().orEmpty()
    if (cleaned.isEmpty()) return null
    return cleaned.uppercase().takeIf { SHA256_HEX_REGEX.matches(it) }
}

private fun extractCertSha256(certs: Map<ApkSignatureScheme, List<X509Certificate>>): String? {
    val order = listOf(ApkSignatureScheme.V31, ApkSignatureScheme.V3, ApkSignatureScheme.V2)
    val cert = order.firstNotNullOfOrNull { certs[it]?.firstOrNull() }
        ?: certs.values.firstNotNullOfOrNull { it.firstOrNull() }
        ?: return null
    val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
    return digest.joinToString("") { "%02X".format(it) }
}

private fun encodeXorBase64(plain: String, key: Int): String {
    if (plain.isEmpty()) return ""
    val bytes = plain.toByteArray(StandardCharsets.UTF_8)
    for (i in bytes.indices) {
        bytes[i] = ((bytes[i].toInt() and 0xFF) xor ((key + i) and 0xFF)).toByte()
    }
    return Base64.getEncoder().encodeToString(bytes)
}

private fun toDescriptor(rawClassName: String, pkg: String): String {
    val fq = when {
        rawClassName.startsWith(".") -> "$pkg$rawClassName"
        !rawClassName.contains(".") -> "$pkg.$rawClassName"
        else -> rawClassName
    }
    return "L${fq.replace('.', '/')};"
}

@Suppress("unused")
val appIntegrityGuardPatch = patch(
    name = "App Integrity Guard",
    description = "Adds defensive startup integrity checks (signing certificate SHA-256 pinning, package-name verification, optional store-installer check, debuggable/debugger detection) across Application and Launcher Activities. For highest assurance against determined reversers, combine with R8/ProGuard and server-verified Google Play Integrity API.",
    default = false,
) {
    category("App Hardening & Defense")
    dependsOn(integrityGuardExtensionPatch)

    val expectedShaOption = stringOption(
        key = "expectedSignatureSha256",
        default = "",
        title = "Expected signing cert SHA-256 (optional)",
        description = "Release keystore SHA-256 (64 hex chars; colons allowed). Leave blank to pin the input APK's certificate. Note: if the output APK is re-signed with a different key, signature check will trigger.",
        required = false,
        validator = { it.isNullOrBlank() || normalizeSha256(it) != null },
    )

    val responseModeOption = stringOption(
        key = "responseMode",
        default = "warn",
        values = linkedMapOf(
            "Warn only (log + Toast, safe for testing)" to "warn",
            "Blocking dialog + Exit" to "dialog",
            "Strict immediate exit" to "exit",
        ),
        title = "Mismatch response mode",
        description = "Action taken when a tamper/integrity check fails at runtime.",
        required = true,
        validator = { it in setOf("warn", "dialog", "exit") },
    )

    val checkSignatureOption = booleanOption(
        key = "checkSignature",
        default = true,
        title = "Verify signing certificate SHA-256",
        description = "Detects unauthorized repackaging or re-signing with a different key.",
        required = false,
    )

    val checkPackageOption = booleanOption(
        key = "checkPackageName",
        default = true,
        title = "Verify package name",
        description = "Detects unauthorized cloning or package renaming.",
        required = false,
    )

    val checkInstallerOption = booleanOption(
        key = "checkInstaller",
        default = false,
        title = "Verify installer source",
        description = "Optional. Ensures the app was installed from the specified store package.",
        required = false,
    )

    val allowedInstallerOption = stringOption(
        key = "allowedInstallerPackage",
        default = "com.android.vending",
        values = linkedMapOf(
            "Google Play Store" to "com.android.vending",
            "Samsung Galaxy Store" to "com.sec.android.app.samsungapps",
            "Huawei AppGallery" to "com.huawei.appmarket",
            "Amazon Appstore" to "com.amazon.venezia",
        ),
        title = "Approved installer package",
        description = "Used when Verify installer source is enabled.",
        required = false,
    )

    val checkDebuggableOption = booleanOption(
        key = "checkDebuggable",
        default = true,
        title = "Detect debuggable flag",
        description = "Flags builds where android:debuggable=\"true\" was injected.",
        required = false,
    )

    val checkDebuggerOption = booleanOption(
        key = "checkDebugger",
        default = false,
        title = "Detect attached debugger",
        description = "Detects active JDWP/debugger attachment (keep off while debugging).",
        required = false,
    )

    val multiPointOption = booleanOption(
        key = "multiPointInjection",
        default = true,
        title = "Multi-point startup injection",
        description = "Injects verification into Application.onCreate(), the launcher Activity, and up to 5 additional Activities so removing a single call isn't enough.",
        required = false,
    )

    execute {
        val logger = Logger.getLogger("AppIntegrityGuard")
        val origPkg = packageMetadata.packageName
        val mode = responseModeOption.value ?: "warn"
        val checkSig = checkSignatureOption.value != false
        val checkPkg = checkPackageOption.value != false
        val checkInst = checkInstallerOption.value == true
        val checkDbgFlag = checkDebuggableOption.value != false
        val checkDebugger = checkDebuggerOption.value == true
        val multiPoint = multiPointOption.value != false

        val expectedSha = if (checkSig) {
            normalizeSha256(expectedShaOption.value)
                ?: runCatching { extractCertSha256(packageMetadata.signingCertificates) }.getOrNull()
        } else {
            null
        }
        val allowedInstaller = if (checkInst) {
            allowedInstallerOption.value?.trim().orEmpty()
        } else {
            ""
        }

        val xorKey = 17 + SecureRandom().nextInt(200)
        var checkMask = 0
        if (checkSig && !expectedSha.isNullOrEmpty()) checkMask = checkMask or 1
        if (checkPkg) checkMask = checkMask or 2
        if (checkInst && allowedInstaller.isNotEmpty()) checkMask = checkMask or 4
        if (checkDbgFlag) checkMask = checkMask or 8
        if (checkDebugger) checkMask = checkMask or 16

        // 1. Configure IntegrityGuard static fields directly inside merged extension DEX.
        var guardDef: ClassDef? = null
        classDefForEach { def ->
            if (def.type == GUARD_DESCRIPTOR) guardDef = def
        }
        val guardClassDef = guardDef
            ?: error("IntegrityGuard extension class not found ($GUARD_DESCRIPTOR).")
        val mutableGuard = mutableClassDefBy(guardClassDef)
        for (field in mutableGuard.staticFields) {
            when (field.name) {
                "EXPECTED_PACKAGE_ENC" -> field.initialValue =
                    MutableStringEncodedValue(ImmutableStringEncodedValue(encodeXorBase64(origPkg, xorKey)))
                "EXPECTED_SHA256_ENC" -> field.initialValue =
                    MutableStringEncodedValue(ImmutableStringEncodedValue(encodeXorBase64(expectedSha.orEmpty(), xorKey)))
                "ALLOWED_INSTALLER_ENC" -> field.initialValue =
                    MutableStringEncodedValue(ImmutableStringEncodedValue(encodeXorBase64(allowedInstaller, xorKey)))
                "RESPONSE_MODE" -> field.initialValue =
                    MutableStringEncodedValue(ImmutableStringEncodedValue(mode))
                "XOR_KEY" -> field.initialValue =
                    MutableIntEncodedValue(ImmutableIntEncodedValue(xorKey))
                "CHECK_MASK" -> field.initialValue =
                    MutableIntEncodedValue(ImmutableIntEncodedValue(checkMask))
            }
        }

        // 2. Discover Application + launcher/additional Activities from AndroidManifest.xml.
        val entryDescriptors = LinkedHashSet<String>()
        resourceXml("AndroidManifest.xml").use { manifest ->
            val app = manifest.root.elements("application").firstOrNull() ?: return@use
            app.attribute("android:name")?.takeIf { it.isNotBlank() }?.let {
                entryDescriptors.add(toDescriptor(it, origPkg))
            }

            val launcherActivities = ArrayList<String>()
            val otherActivities = ArrayList<String>()
            for (act in app.elements("activity")) {
                val rawName = act.attribute("android:name")?.takeIf { it.isNotBlank() } ?: continue
                val desc = toDescriptor(rawName, origPkg)
                val isLauncher = act.elements("intent-filter").any { inf ->
                    inf.elements("action").any { it.attribute("android:name") == "android.intent.action.MAIN" } &&
                        inf.elements("category").any { it.attribute("android:name") == "android.intent.category.LAUNCHER" }
                }
                if (isLauncher) launcherActivities.add(desc) else otherActivities.add(desc)
            }

            entryDescriptors.addAll(launcherActivities)
            if (multiPoint) {
                entryDescriptors.addAll(otherActivities.take(5))
            }
        }

        if (entryDescriptors.isEmpty()) {
            logger.warning("No Application or Activity entry classes found in AndroidManifest.xml; nothing injected.")
            return@execute
        }

        // 3. Inject single-instruction `invoke-static/range {p0}, IntegrityGuard.verify(Context)V`.
        val verifyRef = ImmutableMethodReference(
            GUARD_DESCRIPTOR,
            "verify",
            listOf("Landroid/content/Context;"),
            "V",
        )

        val matchedDefs = ArrayList<ClassDef>()
        classDefForEach { def ->
            if (def.type in entryDescriptors) matchedDefs.add(def)
        }

        var injectedCount = 0
        val injectedTargets = ArrayList<String>()
        for (def in matchedDefs) {
            val mutable = mutableClassDefBy(def)
            val onCreate = mutable.methods.firstOrNull { m ->
                m.name == "onCreate" &&
                    (m.parameterTypes.isEmpty() ||
                        (m.parameterTypes.size == 1 && m.parameterTypes[0].toString() == "Landroid/os/Bundle;")) &&
                    m.returnType == "V"
            } ?: continue
            val impl = onCreate.implementation ?: continue
            val paramRegs = 1 + onCreate.parameterTypes.size // instance `this` + params
            val p0 = impl.registerCount - paramRegs
            if (p0 < 0) continue

            // Insert immediately after super.onCreate(...) so Context & Window are initialized.
            var insertIdx = 0
            for (i in impl.instructions.indices) {
                val insn = impl.instructions[i]
                if (insn.opcode == Opcode.INVOKE_SUPER || insn.opcode == Opcode.INVOKE_SUPER_RANGE) {
                    val mr = (insn as? ReferenceInstruction)?.reference as? MethodReference
                    if (mr?.name == "onCreate") {
                        insertIdx = i + 1
                        break
                    }
                }
            }

            impl.addInstruction(
                insertIdx,
                BuilderInstruction3rc(
                    Opcode.INVOKE_STATIC_RANGE,
                    p0,
                    1,
                    verifyRef,
                ),
            )
            injectedCount++
            injectedTargets.add("${def.type}->onCreate@${insertIdx}")
        }

        logger.info(
            "App Integrity Guard configured: pkg=$origPkg, mode=$mode, mask=0x${Integer.toHexString(checkMask)}, " +
                "certPinned=${!expectedSha.isNullOrEmpty()}, injected=$injectedCount site(s): ${injectedTargets.joinToString(", ")}"
        )
        if (checkSig && !expectedSha.isNullOrEmpty() && expectedShaOption.value.isNullOrBlank()) {
            logger.warning(
                "Note: signature pinned to INPUT APK cert. If Morphe Manager re-signs the output APK with a different key, " +
                    "set 'expectedSignatureSha256' to your release keystore's SHA-256 (or use 'warn' mode while testing)."
            )
        }
    }
}
