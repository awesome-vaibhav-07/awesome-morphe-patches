package app.morphe.patches.all.misc.signature

/**
 * User-configurable options for the Signature Verification Spoof patch.
 */
data class SignatureConfig(
    val spoofSignatureHashCode: Boolean,
    val spoofToCharsString: Boolean,
    val spoofToByteArray: Boolean,
    val spoofSigningInfoFlags: Boolean,
    val spoofHasSigningCertificate: Boolean,
    val scanNativeLibraries: Boolean,
    val preserveThirdPartyChecks: Boolean,
    val customCertificateOverride: String?,
    val generateDetailedReport: Boolean,
)

data class CertInfo(
    val derBytes: ByteArray,
    val sha1Lower: String,
    val sha256Lower: String,
    val md5Lower: String,
    val base64NoWrap: String,
    val hexLower: String,
    val signatureHashCode: Int,
    val subjectDn: String,
    val issuerDn: String,
    val notBefore: String,
    val notAfter: String,
    val schemesDetected: List<String>,
    val hasMultipleSigners: Boolean,
    val hasPastSigningCertificates: Boolean,
    val isUserOverride: Boolean,
)

enum class SignatureCategory(val label: String) {
    LEGACY_GET_SIGNATURES("Legacy PackageInfo.signatures / GET_SIGNATURES"),
    MODERN_SIGNING_INFO("Modern PackageInfo.signingInfo (API 28+)"),
    HAS_SIGNING_CERT("PackageManager.hasSigningCertificate (API 28+)"),
    SIG_HASH_CODE("Signature.hashCode()"),
    SIG_TO_CHARS_STRING("Signature.toCharsString()"),
    SIG_TO_BYTE_ARRAY("Signature.toByteArray()"),
    SIG_BASE64_ENCODED("Base64.encodeToString(Signature.toByteArray())"),
    SIGNING_INFO_MULTI("SigningInfo.hasMultipleSigners()"),
    SIGNING_INFO_HISTORY("SigningInfo.hasPastSigningCertificates()"),
    APK_ARCHIVE_CHECK("Direct APK/JAR signature inspection"),
    HARDCODED_FINGERPRINT("Hardcoded certificate fingerprint"),
    NATIVE_LIBRARY("Native library (.so) signature check"),
    THIRD_PARTY_CHECK("Third-party package signature check (preserved)"),
    TLS_PINNING("TLS Certificate Pinning (preserved)"),
    SERVER_ATTESTATION("Server / hardware attestation / Play Integrity / PairIP"),
}

enum class SignatureHandlingStatus(val label: String) {
    COMPATIBLE("PATCHABLE"),
    PRESERVED("PRESERVED SECURITY"),
    NATIVE_MANUAL_REVIEW("NATIVE MANUAL REVIEW"),
    PARTIAL("PARTIAL / INFORMATIONAL"),
    SERVER_OR_HARDWARE("NOT BYPASSABLE (SERVER/HW)"),
}

sealed class SignatureEditKind {
    data class ReplaceIntResult(
        val moveResultIndex: Int,
        val value: Int,
    ) : SignatureEditKind()

    data class ReplaceStringResult(
        val moveResultIndex: Int,
        val value: String,
    ) : SignatureEditKind()

    data class ReplaceToByteArrayWithBase64Decode(
        val moveResultIndex: Int,
        val base64NoWrap: String,
        val tempReg: Int,
        val targetReg: Int,
    ) : SignatureEditKind()
}

data class SignatureEditTarget(
    val classType: String,
    val methodSignature: String,
    val instructionIndex: Int,
    val category: SignatureCategory,
    val detail: String,
    val kind: SignatureEditKind,
    val requiresDeadPayloadSanitize: Boolean = false,
)

data class SignatureFinding(
    val category: SignatureCategory,
    val status: SignatureHandlingStatus,
    val location: String,
    val detail: String,
)

data class NativeLibFinding(
    val relativePath: String,
    val markers: List<String>,
)

data class SignatureAnalysisReport(
    val packageName: String,
    val certInfo: CertInfo?,
    val certError: String?,
    val scannedClasses: Int,
    val skippedFrameworkClasses: Int,
    val editTargets: List<SignatureEditTarget>,
    val findings: List<SignatureFinding>,
    val nativeFindings: List<NativeLibFinding>,
) {
    val patchableCount: Int
        get() = findings.count { it.status == SignatureHandlingStatus.COMPATIBLE }

    val preservedCount: Int
        get() = findings.count { it.status == SignatureHandlingStatus.PRESERVED }

    val serverOrHardwareCount: Int
        get() = findings.count { it.status == SignatureHandlingStatus.SERVER_OR_HARDWARE }

    val partialCount: Int
        get() = findings.count { it.status == SignatureHandlingStatus.PARTIAL }
}

data class SignaturePatchResult(
    val hashCodePatched: Int = 0,
    val toCharsStringPatched: Int = 0,
    val toByteArrayPatched: Int = 0,
    val base64EncodedPatched: Int = 0,
    val hasMultipleSignersPatched: Int = 0,
    val hasPastCertificatesPatched: Int = 0,
    val hasSigningCertPatched: Int = 0,
    val modifiedClasses: Int = 0,
    val verifiedEdits: Int = 0,
    val failedVerifications: Int = 0,
    val skippedTargets: Int = 0,
) {
    val totalPatched: Int
        get() = hashCodePatched + toCharsStringPatched + toByteArrayPatched +
            base64EncodedPatched + hasMultipleSignersPatched +
            hasPastCertificatesPatched + hasSigningCertPatched
}
