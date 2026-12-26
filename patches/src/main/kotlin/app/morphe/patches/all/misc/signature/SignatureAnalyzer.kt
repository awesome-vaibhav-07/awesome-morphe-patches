package app.morphe.patches.all.misc.signature

import app.morphe.patcher.apk.ApkSignatureScheme
import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.packageMetadata
import app.morphe.patcher.patch.resourceFile
import app.morphe.patches.all.misc.common.MalformedPayloadSanitizer
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction3rc
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Arrays
import java.util.Base64

/**
 * Multi-scheme APK certificate extractor and static analyzer for legacy and modern
 * Android signature verification APIs, hardcoded certificate fingerprints, native
 * library checks, TLS pinning, and server/hardware-backed attestation.
 */
object SignatureAnalyzer {
    private const val MAX_DEX_CERT_HEX_LEN = 16384
    private const val MAX_NATIVE_SCAN_BYTES = 2 * 1024 * 1024
    private const val FLAG_NO_PADDING = 1
    private const val FLAG_NO_WRAP = 2
    private const val FLAG_URL_SAFE = 8

    private val FRAMEWORK_PREFIXES = listOf(
        "Ljava/",
        "Ljavax/",
        "Lkotlin/",
        "Lkotlinx/",
        "Landroidx/",
        "Landroid/support/",
        "Ldalvik/",
        "Lsun/",
        "Lorg/intellij/",
        "Lorg/jetbrains/",
    )

    private val KNOWN_THIRD_PARTY_PACKAGES = setOf(
        "com.google.android.gms",
        "com.android.vending",
        "com.google.android.gsf",
        "com.facebook.katana",
        "com.facebook.wakizashi",
        "com.facebook.orca",
        "com.whatsapp",
        "com.instagram.android",
        "com.sec.android.app.samsungapps",
        "com.huawei.hwid",
        "com.huawei.appmarket",
        "com.amazon.venezia",
    )

    private val NATIVE_SIG_MARKERS = listOf(
        "getPackageInfo",
        "GET_SIGNATURES",
        "signingInfo",
        "hasSigningCertificate",
        "getApkContentsSigners",
        "APK Sig Block 42",
        "META-INF/",
        "CERT.RSA",
        "pairip",
        "libpairipcore",
    )

    private val HEX_CLEAN_REGEX = Regex("[:\\s-]")
    private val HEX_EVEN_REGEX = Regex("^[0-9a-fA-F]+$")

    fun extractCertificate(
        certs: Map<ApkSignatureScheme, List<X509Certificate>>,
        overrideInput: String?,
    ): Pair<CertInfo?, String?> {
        val schemeLabels = LinkedHashSet<String>()
        for ((scheme, list) in certs) {
            if (list.isEmpty()) continue
            val label = when (scheme) {
                ApkSignatureScheme.V31 -> "V3.1"
                ApkSignatureScheme.V3 -> "V3"
                ApkSignatureScheme.V2 -> "V2"
                else -> "Scheme(id=0x${Integer.toHexString(scheme.id)})"
            }
            schemeLabels.add(label)
        }

        val preferredOrder = listOf(
            ApkSignatureScheme.V31,
            ApkSignatureScheme.V3,
            ApkSignatureScheme.V2,
        )
        val schemeCerts = preferredOrder.firstNotNullOfOrNull { s ->
            certs[s]?.takeIf { it.isNotEmpty() }
        } ?: certs.values.firstOrNull { it.isNotEmpty() }.orEmpty()

        val hasMultipleSigners = certs[ApkSignatureScheme.V2]?.let { it.size > 1 } ?: (schemeCerts.size > 1)
        val hasPastCerts = (certs[ApkSignatureScheme.V31]?.size ?: 0) > 1 ||
            (certs[ApkSignatureScheme.V3]?.size ?: 0) > 1

        val trimmedOverride = overrideInput?.trim().orEmpty()
        if (trimmedOverride.isNotEmpty()) {
            val overrideBytes = decodeOverrideDerBytes(trimmedOverride)
                ?: return null to "Invalid customCertificateOverride: expected Base64 X.509 DER or hex-encoded DER bytes (at least 64 bytes)."
            val parsed = runCatching {
                val cf = CertificateFactory.getInstance("X.509")
                cf.generateCertificate(ByteArrayInputStream(overrideBytes)) as X509Certificate
            }.getOrNull()
            return buildCertInfo(
                derBytes = overrideBytes,
                x509 = parsed,
                schemes = schemeLabels.toList(),
                hasMultipleSigners = hasMultipleSigners,
                hasPastCerts = hasPastCerts,
                isUserOverride = true,
            ) to null
        }

        val primaryCert = schemeCerts.firstOrNull()
            ?: return null to "No signing certificates found in APK metadata. Provide customCertificateOverride (Base64/hex DER) if needed."

        return buildCertInfo(
            derBytes = primaryCert.encoded,
            x509 = primaryCert,
            schemes = schemeLabels.toList(),
            hasMultipleSigners = hasMultipleSigners,
            hasPastCerts = hasPastCerts,
            isUserOverride = false,
        ) to null
    }

    private fun decodeOverrideDerBytes(input: String): ByteArray? {
        val cleanedPem = input
            .replace("-----BEGIN CERTIFICATE-----", "")
            .replace("-----END CERTIFICATE-----", "")
            .replace(Regex("\\s+"), "")

        val strippedHex = cleanedPem.replace(HEX_CLEAN_REGEX, "")
        if (strippedHex.length >= 128 && strippedHex.length % 2 == 0 && HEX_EVEN_REGEX.matches(strippedHex)) {
            return ByteArray(strippedHex.length / 2) { idx ->
                strippedHex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
            }
        }

        return runCatching {
            val decoded = Base64.getDecoder().decode(cleanedPem)
            if (decoded.size >= 64) decoded else null
        }.getOrNull()
    }

    private fun buildCertInfo(
        derBytes: ByteArray,
        x509: X509Certificate?,
        schemes: List<String>,
        hasMultipleSigners: Boolean,
        hasPastCerts: Boolean,
        isUserOverride: Boolean,
    ): CertInfo {
        val sha1 = digestHex(derBytes, "SHA-1")
        val sha256 = digestHex(derBytes, "SHA-256")
        val md5 = digestHex(derBytes, "MD5")
        val hexLower = derBytes.joinToString("") { "%02x".format(it) }
        val b64NoWrap = Base64.getEncoder().encodeToString(derBytes)
        return CertInfo(
            derBytes = derBytes,
            sha1Lower = sha1,
            sha256Lower = sha256,
            md5Lower = md5,
            base64NoWrap = b64NoWrap,
            hexLower = hexLower,
            signatureHashCode = Arrays.hashCode(derBytes),
            subjectDn = x509?.subjectX500Principal?.name ?: "(raw DER override)",
            issuerDn = x509?.issuerX500Principal?.name ?: "(raw DER override)",
            notBefore = x509?.notBefore?.toString() ?: "n/a",
            notAfter = x509?.notAfter?.toString() ?: "n/a",
            schemesDetected = schemes.ifEmpty { listOf("Unknown/V1") },
            hasMultipleSigners = hasMultipleSigners,
            hasPastSigningCertificates = hasPastCerts,
            isUserOverride = isUserOverride,
        )
    }

    private fun digestHex(bytes: ByteArray, algo: String): String =
        MessageDigest.getInstance(algo).digest(bytes).joinToString("") { "%02x".format(it) }

    fun encodeAndroidBase64(bytes: ByteArray, flags: Int): String {
        val useUrlSafe = (flags and FLAG_URL_SAFE) != 0
        val noPadding = (flags and FLAG_NO_PADDING) != 0
        val noWrap = (flags and FLAG_NO_WRAP) != 0
        var encoder = if (useUrlSafe) Base64.getUrlEncoder() else Base64.getEncoder()
        if (noPadding) encoder = encoder.withoutPadding()
        val raw = encoder.encodeToString(bytes)
        if (noWrap || raw.isEmpty()) return raw
        val sb = StringBuilder(raw.length + raw.length / 76 + 2)
        var i = 0
        while (i < raw.length) {
            val end = minOf(i + 76, raw.length)
            sb.append(raw, i, end)
            sb.append('\n')
            i = end
        }
        return sb.toString()
    }

    fun analyze(config: SignatureConfig): SignatureAnalysisReport {
        val packageName = runCatching { packageMetadata.packageName }.getOrDefault("unknown")
        val certsMap = runCatching { packageMetadata.signingCertificates }.getOrDefault(emptyMap())
        val (certInfo, certError) = extractCertificate(certsMap, config.customCertificateOverride)

        val editTargets = ArrayList<SignatureEditTarget>()
        val findings = ArrayList<SignatureFinding>()
        var scannedClasses = 0
        var skippedFramework = 0
        var malformedPayloadMethods = 0
        var sanitizablePayloadMethods = 0
        val invalidWidthHistogram = LinkedHashMap<Int, Int>()

        val sha1Colon = certInfo?.sha1Lower?.chunked(2)?.joinToString(":")
        val sha256Colon = certInfo?.sha256Lower?.chunked(2)?.joinToString(":")

        classDefForEach { classDef ->
            val type = classDef.type
            if (FRAMEWORK_PREFIXES.any { type.startsWith(it) }) {
                skippedFramework++
                return@classDefForEach
            }
            scannedClasses++

            // Detect PairIP classes (server/native integrity — report only).
            if (type.startsWith("Lcom/pairip/")) {
                if (findings.count { it.category == SignatureCategory.SERVER_ATTESTATION && it.detail.contains("PairIP") } < 3) {
                    findings.add(
                        SignatureFinding(
                            category = SignatureCategory.SERVER_ATTESTATION,
                            status = SignatureHandlingStatus.SERVER_OR_HARDWARE,
                            location = type,
                            detail = "PairIP integrity/licensing component detected (cannot be bypassed by local signature spoofing).",
                        )
                    )
                }
                return@classDefForEach
            }

            // Detect class-wide signature API context.
            val classHasSigContext = classUsesSignatureApis(classDef)

            for (method in classDef.methods) {
                val impl = runCatching { method.implementation }.getOrNull() ?: continue
                val insns = runCatching { impl.instructions.toList() }.getOrElse { continue }
                val methodSig = buildSignature(method)

                // Inspect malformed ARRAY_PAYLOAD (anti-dexlib2 obfuscation such as elementWidth=13).
                // Still scan the method so real signature checks are found; sanitize dead payloads only at patch time.
                val payloadScan = MalformedPayloadSanitizer.inspect(insns)
                if (payloadScan.hasMalformed) {
                    malformedPayloadMethods++
                    for (w in payloadScan.invalidWidths) {
                        invalidWidthHistogram[w] = (invalidWidthHistogram[w] ?: 0) + 1
                    }
                    if (!payloadScan.canSanitizeDeadOnly) {
                        continue
                    }
                    sanitizablePayloadMethods++
                }
                val needsSanitize = payloadScan.hasMalformed && payloadScan.canSanitizeDeadOnly

                val paramCount = method.parameterTypes.size + if ((method.accessFlags and 0x8) != 0) 0 else 1
                val localLimit = impl.registerCount - paramCount

                var methodHasThirdPartyPkg = false
                var methodHasSelfPkg = false
                var methodHasSigApi = false
                var lastToByteArrayReg = -1
                var lastToByteArrayIdx = -1
                var lastConstIntReg = -1
                var lastConstIntVal = 0

                // Pre-scan method context for package targets & hardcoded fingerprints.
                for (i in insns.indices) {
                    val insn = insns[i]
                    if (insn.opcode == Opcode.CONST_STRING || insn.opcode == Opcode.CONST_STRING_JUMBO) {
                        val s = ((insn as? ReferenceInstruction)?.reference as? StringReference)?.string ?: continue
                        if (s == packageName) methodHasSelfPkg = true
                        if (s in KNOWN_THIRD_PARTY_PACKAGES) methodHasThirdPartyPkg = true
                        if (s.contains("APK Sig Block 42")) {
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.APK_ARCHIVE_CHECK,
                                    status = SignatureHandlingStatus.PARTIAL,
                                    location = "$type->${method.name}@$i",
                                    detail = "Direct APK Signing Block v2/v3 parser marker detected (not auto-patched).",
                                )
                            )
                        }
                        if (certInfo != null) {
                            val lower = s.lowercase()
                            val clean = lower.replace(HEX_CLEAN_REGEX, "")
                            if (clean == certInfo.sha1Lower ||
                                clean == certInfo.sha256Lower ||
                                clean == certInfo.md5Lower ||
                                (sha1Colon != null && lower.contains(sha1Colon)) ||
                                (sha256Colon != null && lower.contains(sha256Colon))
                            ) {
                                findings.add(
                                    SignatureFinding(
                                        category = SignatureCategory.HARDCODED_FINGERPRINT,
                                        status = SignatureHandlingStatus.PARTIAL,
                                        location = "$type->${method.name}@$i",
                                        detail = "Hardcoded fingerprint matching original APK signing certificate detected.",
                                    )
                                )
                            }
                        }
                    } else if (insn is ReferenceInstruction) {
                        val ref = insn.reference
                        if (ref is FieldReference && ref.definingClass == "Landroid/content/pm/PackageInfo;" &&
                            (ref.name == "signatures" || ref.name == "signingInfo")
                        ) {
                            methodHasSigApi = true
                        } else if (ref is MethodReference) {
                            val dc = ref.definingClass
                            val mn = ref.name
                            if (dc == "Landroid/content/Context;" && mn == "getPackageName") methodHasSelfPkg = true
                            if (dc == "Landroid/content/pm/SigningInfo;" || dc == "Landroid/content/pm/Signature;") {
                                methodHasSigApi = true
                            }
                            if (dc == "Landroid/content/pm/PackageManager;" &&
                                (mn == "getPackageInfo" || mn == "hasSigningCertificate" || mn == "getPackageArchiveInfo")
                            ) {
                                methodHasSigApi = true
                            }
                        }
                    }
                }

                val isThirdPartyScoped = config.preserveThirdPartyChecks && methodHasThirdPartyPkg && !methodHasSelfPkg
                val inSignatureContext = methodHasSigApi || classHasSigContext

                for (i in insns.indices) {
                    val insn = insns[i]

                    // Track simple integer literals for Base64.encodeToString(byte[], flags).
                    if (insn.opcode == Opcode.CONST_4 || insn.opcode == Opcode.CONST_16 || insn.opcode == Opcode.CONST) {
                        if (insn is OneRegisterInstruction && insn is com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction) {
                            lastConstIntReg = insn.registerA
                            lastConstIntVal = insn.narrowLiteral
                        }
                        continue
                    }

                    // Detect PackageInfo.signatures / PackageInfo.signingInfo field reads.
                    if (insn.opcode == Opcode.IGET_OBJECT && insn is ReferenceInstruction) {
                        val fr = insn.reference as? FieldReference
                        if (fr != null && fr.definingClass == "Landroid/content/pm/PackageInfo;") {
                            if (fr.name == "signatures") {
                                findings.add(
                                    SignatureFinding(
                                        category = SignatureCategory.LEGACY_GET_SIGNATURES,
                                        status = SignatureHandlingStatus.PARTIAL,
                                        location = "$type->${method.name}@$i",
                                        detail = "Reads legacy PackageInfo.signatures array.",
                                    )
                                )
                            } else if (fr.name == "signingInfo") {
                                findings.add(
                                    SignatureFinding(
                                        category = SignatureCategory.MODERN_SIGNING_INFO,
                                        status = SignatureHandlingStatus.PARTIAL,
                                        location = "$type->${method.name}@$i",
                                        detail = "Reads modern PackageInfo.signingInfo (API 28+).",
                                    )
                                )
                            }
                        }
                        continue
                    }

                    if (!isInvokeOpcode(insn.opcode)) continue
                    val mr = (insn as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    val dc = mr.definingClass
                    val mn = mr.name

                    // Preserve TLS pinning (never weaken HTTPS security).
                    if (dc == "Lokhttp3/CertificatePinner;" || dc == "Lokhttp3/CertificatePinner\$Builder;") {
                        if (findings.count { it.category == SignatureCategory.TLS_PINNING } < 3) {
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.TLS_PINNING,
                                    status = SignatureHandlingStatus.PRESERVED,
                                    location = "$type->${method.name}@$i",
                                    detail = "TLS CertificatePinner preserved (never modified).",
                                )
                            )
                        }
                        continue
                    }

                    // Report server-side & hardware-backed integrity checks honestly.
                    if ((dc == "Landroid/security/keystore/KeyGenParameterSpec\$Builder;" && mn == "setAttestationChallenge") ||
                        dc.startsWith("Lcom/google/android/play/core/integrity/") ||
                        (dc.contains("SafetyNet") && mn == "attest")
                    ) {
                        findings.add(
                            SignatureFinding(
                                category = SignatureCategory.SERVER_ATTESTATION,
                                status = SignatureHandlingStatus.SERVER_OR_HARDWARE,
                                location = "$type->${method.name}@$i",
                                detail = "Server/hardware attestation ($dc->$mn) cannot be bypassed locally.",
                            )
                        )
                        continue
                    }

                    // Report direct JAR/APK archive signature checks.
                    if ((dc == "Ljava/util/jar/JarEntry;" && (mn == "getCertificates" || mn == "getCodeSigners")) ||
                        (dc == "Landroid/content/pm/PackageManager;" && mn == "getPackageArchiveInfo")
                    ) {
                        findings.add(
                            SignatureFinding(
                                category = SignatureCategory.APK_ARCHIVE_CHECK,
                                status = SignatureHandlingStatus.PARTIAL,
                                location = "$type->${method.name}@$i",
                                detail = "Direct archive signature check ($dc->$mn) reported only.",
                            )
                        )
                        continue
                    }

                    if (certInfo == null) continue

                    val moveResultIdx = findMoveResultIndex(insns, i)
                    val moveResultInsn = moveResultIdx?.let { insns[it] }

                    // 1. PackageManager.hasSigningCertificate (API 28+)
                    if (config.spoofHasSigningCertificate &&
                        dc == "Landroid/content/pm/PackageManager;" &&
                        mn == "hasSigningCertificate" &&
                        mr.returnType == "Z" &&
                        moveResultIdx != null &&
                        moveResultInsn?.opcode == Opcode.MOVE_RESULT
                    ) {
                        if (isThirdPartyScoped) {
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.THIRD_PARTY_CHECK,
                                    status = SignatureHandlingStatus.PRESERVED,
                                    location = "$type->${method.name}@$i",
                                    detail = "Skipped hasSigningCertificate targeting third-party package.",
                                )
                            )
                        } else {
                            editTargets.add(
                                SignatureEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    instructionIndex = i,
                                    category = SignatureCategory.HAS_SIGNING_CERT,
                                    detail = "PackageManager.hasSigningCertificate -> true",
                                    kind = SignatureEditKind.ReplaceIntResult(moveResultIdx, 1),
                                    requiresDeadPayloadSanitize = needsSanitize,
                                )
                            )
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.HAS_SIGNING_CERT,
                                    status = SignatureHandlingStatus.COMPATIBLE,
                                    location = "$type->${method.name}@$i",
                                    detail = "Override self hasSigningCertificate() result to true.",
                                )
                            )
                        }
                        continue
                    }

                    // 2. SigningInfo.hasMultipleSigners() / hasPastSigningCertificates() (API 28+)
                    if (config.spoofSigningInfoFlags &&
                        dc == "Landroid/content/pm/SigningInfo;" &&
                        (mn == "hasMultipleSigners" || mn == "hasPastSigningCertificates") &&
                        mr.returnType == "Z" &&
                        moveResultIdx != null &&
                        moveResultInsn?.opcode == Opcode.MOVE_RESULT
                    ) {
                        if (!isThirdPartyScoped) {
                            val isMulti = mn == "hasMultipleSigners"
                            val expectedVal = if (isMulti) {
                                if (certInfo.hasMultipleSigners) 1 else 0
                            } else {
                                if (certInfo.hasPastSigningCertificates) 1 else 0
                            }
                            val cat = if (isMulti) SignatureCategory.SIGNING_INFO_MULTI else SignatureCategory.SIGNING_INFO_HISTORY
                            editTargets.add(
                                SignatureEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    instructionIndex = i,
                                    category = cat,
                                    detail = "SigningInfo.$mn() -> ${expectedVal == 1}",
                                    kind = SignatureEditKind.ReplaceIntResult(moveResultIdx, expectedVal),
                                    requiresDeadPayloadSanitize = needsSanitize,
                                )
                            )
                            findings.add(
                                SignatureFinding(
                                    category = cat,
                                    status = SignatureHandlingStatus.COMPATIBLE,
                                    location = "$type->${method.name}@$i",
                                    detail = "Match original APK SigningInfo.$mn() = ${expectedVal == 1}.",
                                )
                            )
                        }
                        continue
                    }

                    // 3. Signature.hashCode() -> exact Arrays.hashCode(originalCertDer)
                    if (config.spoofSignatureHashCode &&
                        inSignatureContext &&
                        dc == "Landroid/content/pm/Signature;" &&
                        mn == "hashCode" &&
                        mr.parameterTypes.isEmpty() &&
                        mr.returnType == "I" &&
                        moveResultIdx != null &&
                        moveResultInsn?.opcode == Opcode.MOVE_RESULT
                    ) {
                        if (isThirdPartyScoped) {
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.THIRD_PARTY_CHECK,
                                    status = SignatureHandlingStatus.PRESERVED,
                                    location = "$type->${method.name}@$i",
                                    detail = "Skipped Signature.hashCode() targeting third-party package.",
                                )
                            )
                        } else {
                            editTargets.add(
                                SignatureEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    instructionIndex = i,
                                    category = SignatureCategory.SIG_HASH_CODE,
                                    detail = "Signature.hashCode() -> ${certInfo.signatureHashCode}",
                                    kind = SignatureEditKind.ReplaceIntResult(moveResultIdx, certInfo.signatureHashCode),
                                    requiresDeadPayloadSanitize = needsSanitize,
                                )
                            )
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.SIG_HASH_CODE,
                                    status = SignatureHandlingStatus.COMPATIBLE,
                                    location = "$type->${method.name}@$i",
                                    detail = "Return original Signature.hashCode() (${certInfo.signatureHashCode}).",
                                )
                            )
                        }
                        continue
                    }

                    // 4. Signature.toCharsString() -> exact lowercase hex of originalCertDer
                    if (config.spoofToCharsString &&
                        inSignatureContext &&
                        dc == "Landroid/content/pm/Signature;" &&
                        mn == "toCharsString" &&
                        mr.parameterTypes.isEmpty() &&
                        mr.returnType == "Ljava/lang/String;" &&
                        moveResultIdx != null &&
                        moveResultInsn?.opcode == Opcode.MOVE_RESULT_OBJECT &&
                        certInfo.hexLower.length <= MAX_DEX_CERT_HEX_LEN
                    ) {
                        if (isThirdPartyScoped) {
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.THIRD_PARTY_CHECK,
                                    status = SignatureHandlingStatus.PRESERVED,
                                    location = "$type->${method.name}@$i",
                                    detail = "Skipped Signature.toCharsString() targeting third-party package.",
                                )
                            )
                        } else {
                            editTargets.add(
                                SignatureEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    instructionIndex = i,
                                    category = SignatureCategory.SIG_TO_CHARS_STRING,
                                    detail = "Signature.toCharsString() -> original hex (${certInfo.hexLower.length} chars)",
                                    kind = SignatureEditKind.ReplaceStringResult(moveResultIdx, certInfo.hexLower),
                                    requiresDeadPayloadSanitize = needsSanitize,
                                )
                            )
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.SIG_TO_CHARS_STRING,
                                    status = SignatureHandlingStatus.COMPATIBLE,
                                    location = "$type->${method.name}@$i",
                                    detail = "Return original lowercase hex certificate string.",
                                )
                            )
                        }
                        continue
                    }

                    // 5. Signature.toByteArray() -> Base64.decode(origB64, NO_WRAP) when an unused local reg exists
                    if (config.spoofToByteArray &&
                        inSignatureContext &&
                        dc == "Landroid/content/pm/Signature;" &&
                        mn == "toByteArray" &&
                        mr.parameterTypes.isEmpty() &&
                        mr.returnType == "[B" &&
                        moveResultIdx != null &&
                        moveResultInsn?.opcode == Opcode.MOVE_RESULT_OBJECT &&
                        moveResultInsn is OneRegisterInstruction &&
                        certInfo.base64NoWrap.length <= MAX_DEX_CERT_HEX_LEN
                    ) {
                        if (isThirdPartyScoped) {
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.THIRD_PARTY_CHECK,
                                    status = SignatureHandlingStatus.PRESERVED,
                                    location = "$type->${method.name}@$i",
                                    detail = "Skipped Signature.toByteArray() targeting third-party package.",
                                )
                            )
                            continue
                        }

                        val targetReg = moveResultInsn.registerA
                        lastToByteArrayReg = targetReg
                        lastToByteArrayIdx = i

                        val unusedTempReg = findCompletelyUnusedLocalRegister(insns, localLimit, targetReg)
                        if (targetReg in 0..15 && unusedTempReg >= 0) {
                            editTargets.add(
                                SignatureEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    instructionIndex = i,
                                    category = SignatureCategory.SIG_TO_BYTE_ARRAY,
                                    detail = "Signature.toByteArray() -> Base64.decode(origCert, NO_WRAP) [tmp=v$unusedTempReg]",
                                    kind = SignatureEditKind.ReplaceToByteArrayWithBase64Decode(
                                        moveResultIndex = moveResultIdx,
                                        base64NoWrap = certInfo.base64NoWrap,
                                        tempReg = unusedTempReg,
                                        targetReg = targetReg,
                                    ),
                                    requiresDeadPayloadSanitize = needsSanitize,
                                )
                            )
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.SIG_TO_BYTE_ARRAY,
                                    status = SignatureHandlingStatus.COMPATIBLE,
                                    location = "$type->${method.name}@$i",
                                    detail = "Return original certificate DER bytes via android.util.Base64.decode.",
                                )
                            )
                            // Handled directly at toByteArray(); clear fallback marker.
                            lastToByteArrayReg = -1
                        } else {
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.SIG_TO_BYTE_ARRAY,
                                    status = SignatureHandlingStatus.PARTIAL,
                                    location = "$type->${method.name}@$i",
                                    detail = "No completely unused local register (v0-v15) for Base64.decode; checking Base64.encodeToString fallback.",
                                )
                            )
                        }
                        continue
                    }

                    // 5b. Fallback: Base64.encodeToString(sig.toByteArray(), flags) when toByteArray had no free reg.
                    if (config.spoofToByteArray &&
                        !isThirdPartyScoped &&
                        lastToByteArrayReg >= 0 &&
                        i - lastToByteArrayIdx in 1..6 &&
                        dc == "Landroid/util/Base64;" &&
                        mn == "encodeToString" &&
                        mr.returnType == "Ljava/lang/String;" &&
                        insn is Instruction35c &&
                        insn.registerCount >= 2 &&
                        insn.registerC == lastToByteArrayReg &&
                        moveResultIdx != null &&
                        moveResultInsn?.opcode == Opcode.MOVE_RESULT_OBJECT
                    ) {
                        val b64Flags = if (insn.registerD == lastConstIntReg) lastConstIntVal else 0
                        val encoded = encodeAndroidBase64(certInfo.derBytes, b64Flags)
                        if (encoded.length <= MAX_DEX_CERT_HEX_LEN) {
                            editTargets.add(
                                SignatureEditTarget(
                                    classType = type,
                                    methodSignature = methodSig,
                                    instructionIndex = i,
                                    category = SignatureCategory.SIG_BASE64_ENCODED,
                                    detail = "Base64.encodeToString(sig.toByteArray(), $b64Flags) -> original cert Base64",
                                    kind = SignatureEditKind.ReplaceStringResult(moveResultIdx, encoded),
                                    requiresDeadPayloadSanitize = needsSanitize,
                                )
                            )
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.SIG_BASE64_ENCODED,
                                    status = SignatureHandlingStatus.COMPATIBLE,
                                    location = "$type->${method.name}@$i",
                                    detail = "Fallback replaced Base64.encodeToString() with original certificate Base64.",
                                )
                            )
                            lastToByteArrayReg = -1
                        }
                    }
                }
            }
        }

        // 6. Optional bounded scan of native libraries (lib/*/*.so) for manual review reporting.
        val nativeFindings = ArrayList<NativeLibFinding>()
        if (config.scanNativeLibraries) {
            val libDir = runCatching { resourceFile("lib") }.getOrNull()
            if (libDir != null && libDir.exists() && libDir.isDirectory) {
                for (abiDir in libDir.listFiles().orEmpty()) {
                    if (!abiDir.isDirectory) continue
                    for (so in abiDir.listFiles().orEmpty()) {
                        if (!so.isFile || !so.name.endsWith(".so")) continue
                        val markers = scanNativeLibMarkers(so)
                        if (markers.isNotEmpty()) {
                            val rel = "lib/${abiDir.name}/${so.name}"
                            nativeFindings.add(NativeLibFinding(rel, markers))
                            findings.add(
                                SignatureFinding(
                                    category = SignatureCategory.NATIVE_LIBRARY,
                                    status = SignatureHandlingStatus.NATIVE_MANUAL_REVIEW,
                                    location = rel,
                                    detail = "Native marker(s): ${markers.joinToString(", ")} (not auto-patched).",
                                )
                            )
                        }
                    }
                }
            }
        }

        if (malformedPayloadMethods > 0) {
            findings.add(
                SignatureFinding(
                    category = SignatureCategory.LEGACY_GET_SIGNATURES,
                    status = SignatureHandlingStatus.PARTIAL,
                    location = "classes*.dex",
                    detail = "$malformedPayloadMethods method(s) contain malformed ArrayPayload (widths=$invalidWidthHistogram); $sanitizablePayloadMethods have unreachable dead payloads safe to NOP-pad when patched.",
                )
            )
        }

        return SignatureAnalysisReport(
            packageName = packageName,
            certInfo = certInfo,
            certError = certError,
            scannedClasses = scannedClasses,
            skippedFrameworkClasses = skippedFramework,
            editTargets = editTargets,
            findings = findings,
            nativeFindings = nativeFindings,
        )
    }

    private fun scanNativeLibMarkers(soFile: File): List<String> {
        val bytes = runCatching {
            val toRead = minOf(soFile.length(), MAX_NATIVE_SCAN_BYTES.toLong()).toInt()
            soFile.inputStream().use { input ->
                val buf = ByteArray(toRead)
                var offset = 0
                while (offset < toRead) {
                    val n = input.read(buf, offset, toRead - offset)
                    if (n <= 0) break
                    offset += n
                }
                if (offset == toRead) buf else buf.copyOf(offset)
            }
        }.getOrNull() ?: return emptyList()

        val text = String(bytes, Charsets.ISO_8859_1)
        val hits = ArrayList<String>()
        for (marker in NATIVE_SIG_MARKERS) {
            if (text.contains(marker)) hits.add(marker)
        }
        return hits
    }

    private fun classUsesSignatureApis(classDef: com.android.tools.smali.dexlib2.iface.ClassDef): Boolean {
        for (m in classDef.methods) {
            val impl = runCatching { m.implementation }.getOrNull() ?: continue
            val insns = runCatching { impl.instructions }.getOrNull() ?: continue
            for (insn in insns) {
                if (insn !is ReferenceInstruction) continue
                when (val ref = insn.reference) {
                    is FieldReference -> {
                        if (ref.definingClass == "Landroid/content/pm/PackageInfo;" &&
                            (ref.name == "signatures" || ref.name == "signingInfo")
                        ) {
                            return true
                        }
                    }
                    is MethodReference -> {
                        if (ref.definingClass == "Landroid/content/pm/SigningInfo;") return true
                        if (ref.definingClass == "Landroid/content/pm/PackageManager;" &&
                            (ref.name == "hasSigningCertificate" || ref.name == "getPackageInfo")
                        ) {
                            return true
                        }
                    }
                }
            }
        }
        return false
    }

    private fun findCompletelyUnusedLocalRegister(
        insns: List<Instruction>,
        localLimit: Int,
        excludeReg: Int,
    ): Int {
        val max = minOf(localLimit, 16)
        for (cand in 0 until max) {
            if (cand == excludeReg) continue
            var used = false
            for (insn in insns) {
                if (instructionTouchesRegister(insn, cand)) {
                    used = true
                    break
                }
            }
            if (!used) return cand
        }
        return -1
    }

    private fun instructionTouchesRegister(insn: Instruction, reg: Int): Boolean {
        if (insn is OneRegisterInstruction && insn.registerA == reg) return true
        if (insn is TwoRegisterInstruction && (insn.registerA == reg || insn.registerB == reg)) return true
        if (insn is ThreeRegisterInstruction &&
            (insn.registerA == reg || insn.registerB == reg || insn.registerC == reg)
        ) {
            return true
        }
        if (insn is Instruction35c) {
            val cnt = insn.registerCount
            if (cnt >= 1 && insn.registerC == reg) return true
            if (cnt >= 2 && insn.registerD == reg) return true
            if (cnt >= 3 && insn.registerE == reg) return true
            if (cnt >= 4 && insn.registerF == reg) return true
            if (cnt >= 5 && insn.registerG == reg) return true
        }
        if (insn is Instruction3rc) {
            val start = insn.startRegister
            if (reg in start until (start + insn.registerCount)) return true
        }
        return false
    }

    private fun isInvokeOpcode(op: Opcode): Boolean =
        op == Opcode.INVOKE_VIRTUAL ||
            op == Opcode.INVOKE_VIRTUAL_RANGE ||
            op == Opcode.INVOKE_STATIC ||
            op == Opcode.INVOKE_STATIC_RANGE

    private fun findMoveResultIndex(insns: List<Instruction>, invokeIdx: Int): Int? {
        val next = invokeIdx + 1
        if (next >= insns.size) return null
        val op = insns[next].opcode
        return if (op == Opcode.MOVE_RESULT || op == Opcode.MOVE_RESULT_OBJECT) next else null
    }

    internal fun buildSignature(method: Method): String {
        val params = method.parameterTypes.joinToString("") { it.toString() }
        return "${method.name}($params)${method.returnType}"
    }
}
