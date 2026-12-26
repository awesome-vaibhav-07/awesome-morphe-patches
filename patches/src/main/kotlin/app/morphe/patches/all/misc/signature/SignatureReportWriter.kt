package app.morphe.patches.all.misc.signature

import app.morphe.patcher.patch.resourceXmlOrNull
import app.morphe.patcher.xml.XmlElement
import java.util.logging.Logger

/**
 * Formats detailed pre-patch and post-patch reports for Signature Verification Spoof
 * and writes non-conflicting audit metadata into AndroidManifest.xml.
 */
object SignatureReportWriter {
    fun logPrePatchReport(report: SignatureAnalysisReport, config: SignatureConfig, logger: Logger) {
        val sb = StringBuilder()
        sb.appendLine("================================================================")
        sb.appendLine(" Signature Verification Spoof — Pre-Patch Analysis Report")
        sb.appendLine("================================================================")
        sb.appendLine(" Target package              : ${report.packageName}")
        sb.appendLine(" Scanned classes             : ${report.scannedClasses} (skipped ${report.skippedFrameworkClasses} framework)")

        val cert = report.certInfo
        if (cert != null) {
            sb.appendLine(" Certificate source          : ${if (cert.isUserOverride) "User override" else "Original APK"}")
            sb.appendLine(" Signing schemes detected    : ${cert.schemesDetected.joinToString(", ")}")
            sb.appendLine(" Multi-signer APK            : ${cert.hasMultipleSigners}")
            sb.appendLine(" Rotation history present    : ${cert.hasPastSigningCertificates}")
            sb.appendLine(" Subject DN                  : ${cert.subjectDn}")
            sb.appendLine(" Valid window                : ${cert.notBefore} -> ${cert.notAfter}")
            sb.appendLine(" DER length                  : ${cert.derBytes.size} bytes")
            sb.appendLine(" Signature.hashCode()        : ${cert.signatureHashCode}")
            sb.appendLine(" SHA-1                       : ${cert.sha1Lower}")
            sb.appendLine(" SHA-256                     : ${cert.sha256Lower}")
            sb.appendLine(" MD5                         : ${cert.md5Lower}")
        } else {
            sb.appendLine(" Certificate extraction ERR  : ${report.certError}")
        }

        sb.appendLine("----------------------------------------------------------------")
        sb.appendLine(" Preserve 3rd-party checks   : ${config.preserveThirdPartyChecks}")
        sb.appendLine(" Patchable call sites        : ${report.editTargets.size}")
        sb.appendLine(" Preserved security checks   : ${report.preservedCount}")
        sb.appendLine(" Partial/informational       : ${report.partialCount}")
        sb.appendLine(" Native libs flagged (.so)   : ${report.nativeFindings.size}")
        sb.appendLine(" Server/HW attestation warns : ${report.serverOrHardwareCount}")

        val grouped = report.findings.groupBy { it.category }
        if (grouped.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine(" Breakdown by category:")
            for ((cat, list) in grouped) {
                sb.appendLine("   - ${cat.label}: ${list.size} [${list.first().status.label}]")
            }
        }
        val payloadNote = report.findings.firstOrNull { it.location == "classes*.dex" }
        if (payloadNote != null) {
            sb.appendLine()
            sb.appendLine(" Obfuscation note: ${payloadNote.detail}")
        }
        sb.appendLine("================================================================")
        logger.info(sb.toString())
    }

    fun logPostPatchReport(report: SignatureAnalysisReport, result: SignaturePatchResult, logger: Logger) {
        val sb = StringBuilder()
        sb.appendLine("================================================================")
        sb.appendLine(" Signature Verification Spoof — Patching Results")
        sb.appendLine("================================================================")
        sb.appendLine(" Modified DEX classes              : ${result.modifiedClasses}")
        sb.appendLine(" Total call sites updated          : ${result.totalPatched}")
        sb.appendLine("   • Signature.hashCode()          : ${result.hashCodePatched}")
        sb.appendLine("   • Signature.toCharsString()     : ${result.toCharsStringPatched}")
        sb.appendLine("   • Signature.toByteArray()       : ${result.toByteArrayPatched}")
        sb.appendLine("   • Base64.encodeToString(sig)    : ${result.base64EncodedPatched}")
        sb.appendLine("   • SigningInfo.hasMultipleSigners: ${result.hasMultipleSignersPatched}")
        sb.appendLine("   • SigningInfo.hasPastSignCerts  : ${result.hasPastCertificatesPatched}")
        sb.appendLine("   • PM.hasSigningCertificate()    : ${result.hasSigningCertPatched}")
        sb.appendLine(" Verified edits                    : ${result.verifiedEdits}")
        sb.appendLine(" Verification failures             : ${result.failedVerifications}")
        sb.appendLine(" Skipped targets                   : ${result.skippedTargets}")

        if (report.nativeFindings.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine(" LIMITATION: ${report.nativeFindings.size} native library (.so) file(s) contain signature-check markers.")
            sb.appendLine(" Native libraries are not auto-modified to avoid binary corruption.")
        }
        if (report.serverOrHardwareCount > 0) {
            sb.appendLine()
            sb.appendLine(" LIMITATION: ${report.serverOrHardwareCount} server/hardware attestation signal(s) detected.")
            sb.appendLine(" Play Integrity, SafetyNet, Hardware Key Attestation, and PairIP cannot be bypassed locally.")
        }
        sb.appendLine("================================================================")
        logger.info(sb.toString())
    }

    fun writeManifestAuditMetadata(
        report: SignatureAnalysisReport,
        result: SignaturePatchResult,
        logger: Logger,
    ) {
        runCatching {
            resourceXmlOrNull("AndroidManifest.xml")?.use { manifest ->
                val app = manifest.root.children("application").firstOrNull() ?: return@use
                setOrAppendMetaData(app, "morphe.signature_spoof.patched", result.totalPatched.toString())
                setOrAppendMetaData(app, "morphe.signature_spoof.classes", result.modifiedClasses.toString())
                setOrAppendMetaData(app, "morphe.signature_spoof.verified", result.verifiedEdits.toString())
                setOrAppendMetaData(app, "morphe.signature_spoof.native_warnings", report.nativeFindings.size.toString())
                setOrAppendMetaData(app, "morphe.signature_spoof.attestation_warnings", report.serverOrHardwareCount.toString())
            }
        }.onFailure { err ->
            logger.warning("Could not write signature spoof audit metadata: ${err.message}")
        }
    }

    private fun setOrAppendMetaData(application: XmlElement, name: String, value: String) {
        val existing = application.children("meta-data").firstOrNull {
            it.attribute("android:name") == name
        }
        if (existing != null) {
            existing.setAttribute("android:value", value)
        } else {
            application.appendChild("meta-data") {
                setAttribute("android:name", name)
                setAttribute("android:value", value)
            }
        }
    }
}
