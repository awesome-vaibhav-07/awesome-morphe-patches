package app.morphe.patches.all.misc.signature

import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.stringOption
import java.util.logging.Logger

@Suppress("unused")
val signatureVerificationSpoofPatch = patch(
    name = "Signature Verification Spoof",
    description = "Extracts the original APK signing certificate across V2/V3/V3.1 (and fallback) schemes and provides targeted compatibility for legacy and modern self-signature checks (Signature.hashCode, toCharsString, toByteArray via android.util.Base64.decode, SigningInfo flags, and self-scoped hasSigningCertificate). Preserves third-party checks and TLS pinning, and honestly reports native libraries and server/hardware attestation.",
    default = false,
) {
    category("Compatibility & Modification")

    val spoofHashCodeOption = booleanOption(
        key = "spoofSignatureHashCode",
        default = true,
        title = "Spoof Signature.hashCode()",
        description = "Returns Arrays.hashCode(originalCertDer) for self-signature Signature.hashCode() calls.",
        required = false,
    )

    val spoofToCharsOption = booleanOption(
        key = "spoofToCharsString",
        default = true,
        title = "Spoof Signature.toCharsString()",
        description = "Returns the original signing certificate lowercase hex string for Signature.toCharsString() calls.",
        required = false,
    )

    val spoofToByteArrayOption = booleanOption(
        key = "spoofToByteArray",
        default = true,
        title = "Spoof Signature.toByteArray()",
        description = "Returns original certificate DER bytes via android.util.Base64.decode when an unused local register is available, with Base64.encodeToString fallback.",
        required = false,
    )

    val spoofSigningInfoOption = booleanOption(
        key = "spoofSigningInfoFlags",
        default = true,
        title = "Match SigningInfo multi-signer/rotation flags",
        description = "API 28+. Matches SigningInfo.hasMultipleSigners() and hasPastSigningCertificates() to the original APK signing metadata.",
        required = false,
    )

    val spoofHasSigCertOption = booleanOption(
        key = "spoofHasSigningCertificate",
        default = true,
        title = "Compat for PackageManager.hasSigningCertificate",
        description = "API 28+. Overrides self-scoped PackageManager.hasSigningCertificate() calls to true while skipping third-party package checks.",
        required = false,
    )

    val scanNativeOption = booleanOption(
        key = "scanNativeLibraries",
        default = true,
        title = "Scan native libraries (.so)",
        description = "Reports lib/*/*.so binaries containing signature verification markers for manual review (never corrupts .so files).",
        required = false,
    )

    val preserveThirdPartyOption = booleanOption(
        key = "preserveThirdPartyChecks",
        default = true,
        title = "Preserve third-party package checks",
        description = "Recommended. Skips checks targeting known third-party packages such as com.google.android.gms, com.android.vending, or com.facebook.katana.",
        required = false,
    )

    val customCertOption = stringOption(
        key = "customCertificateOverride",
        default = "",
        title = "Custom X.509 certificate override (optional)",
        description = "Optional Base64 (PEM or raw) or hex-encoded DER certificate bytes. Leave blank to extract automatically from the input APK.",
        required = false,
    )

    val detailedReportOption = booleanOption(
        key = "generateDetailedReport",
        default = true,
        title = "Generate Detailed Patch Report",
        description = "Logs full pre-patch and post-patch reports and writes summary audit metadata into AndroidManifest.xml.",
        required = false,
    )

    execute {
        val logger = Logger.getLogger("SignatureSpoof")
        val config = SignatureConfig(
            spoofSignatureHashCode = spoofHashCodeOption.value != false,
            spoofToCharsString = spoofToCharsOption.value != false,
            spoofToByteArray = spoofToByteArrayOption.value != false,
            spoofSigningInfoFlags = spoofSigningInfoOption.value != false,
            spoofHasSigningCertificate = spoofHasSigCertOption.value != false,
            scanNativeLibraries = scanNativeOption.value != false,
            preserveThirdPartyChecks = preserveThirdPartyOption.value != false,
            customCertificateOverride = customCertOption.value?.takeIf { it.isNotBlank() },
            generateDetailedReport = detailedReportOption.value != false,
        )

        val report = SignatureAnalyzer.analyze(config)
        if (config.generateDetailedReport) {
            SignatureReportWriter.logPrePatchReport(report, config, logger)
        }

        if (report.certInfo == null) {
            logger.warning("Skipping bytecode edits: ${report.certError}")
            return@execute
        }

        val result = SignatureBytecodePatcher.apply(report, logger)

        if (config.generateDetailedReport) {
            SignatureReportWriter.logPostPatchReport(report, result, logger)
            SignatureReportWriter.writeManifestAuditMetadata(report, result, logger)
        }
    }
}
