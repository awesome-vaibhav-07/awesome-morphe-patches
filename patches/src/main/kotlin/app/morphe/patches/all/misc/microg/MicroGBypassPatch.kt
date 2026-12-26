package app.morphe.patches.all.misc.microg

import app.morphe.patcher.apk.ApkSignatureScheme
import app.morphe.patcher.patch.booleanOption
import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.mutableClassDefBy
import app.morphe.patcher.patch.packageMetadata
import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.resourceXml
import app.morphe.patcher.patch.stringOption
import app.morphe.patcher.string
import app.morphe.patcher.patch.replaceStrings
import app.morphe.patcher.util.proxy.mutableTypes.encodedValue.MutableStringEncodedValue
import app.morphe.patcher.xml.XmlElement
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.android.tools.smali.dexlib2.immutable.value.ImmutableStringEncodedValue
import io.github.universalmicrog.patches.all.misc.microg.AccountManagerFallbackPatch
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.logging.Logger

private val VALID_PACKAGE_REGEX = Regex("^[a-z]\\w*(\\.[a-z]\\w*)+$")
private val SHA1_HEX_REGEX = Regex("^[0-9a-fA-F]{40}$")
private val SIGNATURE_SEPARATORS_REGEX = Regex("[:\\s-]")

internal fun resolveGmsPackageName(vendorGroupId: String, configured: String): String {
    val trimmed = configured.trim()
    if (trimmed.isNotEmpty() && !trimmed.equals("Default", ignoreCase = true)) {
        return trimmed
    }
    return if (vendorGroupId == "org.microg") {
        "org.microg.gms"
    } else {
        "$vendorGroupId.android.gms"
    }
}

internal fun normalizeSignatureSha1(input: String?): String? {
    val cleaned = input?.replace(SIGNATURE_SEPARATORS_REGEX, "")?.trim().orEmpty()
    if (cleaned.isEmpty()) return null
    return cleaned.lowercase().takeIf { SHA1_HEX_REGEX.matches(it) }
}

internal fun extractSigningCertSha1(
    certs: Map<ApkSignatureScheme, List<X509Certificate>>,
): String? {
    val order = listOf(
        ApkSignatureScheme.V31,
        ApkSignatureScheme.V3,
        ApkSignatureScheme.V2,
    )
    val cert = order.firstNotNullOfOrNull { certs[it]?.firstOrNull() }
        ?: certs.values.firstNotNullOfOrNull { it.firstOrNull() }
        ?: return null
    val digest = MessageDigest.getInstance("SHA-1").digest(cert.encoded)
    return digest.joinToString("") { "%02x".format(it) }
}

private fun rewriteGmsString(value: String, vendorGroupId: String, gmsPkg: String): String {
    var out = value
    if (out.contains(GmsConstants.GMS_PACKAGE_NAME)) {
        out = out.replace(GmsConstants.GMS_PACKAGE_NAME, gmsPkg)
    }
    if (out.startsWith("com.google.android.c2dm.")) {
        out = out.replaceFirst("com.google.android.c2dm.", "$vendorGroupId.android.c2dm.")
    }
    if (out.startsWith("com.google.android.gsf.")) {
        out = out.replaceFirst("com.google.android.gsf.", "$vendorGroupId.android.gsf.")
    }
    if (out.startsWith("content://com.google.settings")) {
        out = out.replaceFirst("content://com.google.settings", "content://$vendorGroupId.settings")
    }
    if (out.startsWith("content://com.google.android.gsf.")) {
        out = out.replaceFirst("content://com.google.android.gsf.", "content://$vendorGroupId.android.gsf.")
    }
    return out
}

private fun setOrAppendMetaData(application: XmlElement, name: String, value: String) {
    val existing = application.elements("meta-data").firstOrNull {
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

@Suppress("unused")
val microGBypassPatch = patch(
    name = "Redirect Play Services to MicroG",
    description = "Redirects Google Play Services permissions, actions, providers, package references, and availability checks to MicroG / GmsCore so any compatible app can use MicroG instead. Pair with \"Clone APK\" if you want to install alongside the original app.",
    default = false,
) {
    category("MicroG & Compatibility")

    val gmsVendorOption = stringOption(
        key = "gmsVendorGroupId",
        default = "app.revanced",
        values = linkedMapOf(
            "MicroG-RE / ReVanced (app.revanced)" to "app.revanced",
            "Morphe GmsCore (app.morphe)" to "app.morphe",
            "Standard MicroG (org.microg)" to "org.microg",
        ),
        title = "MicroG vendor group ID",
        description = "Base package prefix of your MicroG / GmsCore install (e.g. app.revanced, app.morphe, or org.microg).",
        required = true,
        validator = { it != null && VALID_PACKAGE_REGEX.matches(it.trim()) },
    )

    val gmsPackageOption = stringOption(
        key = "gmsPackageName",
        default = "Default",
        values = linkedMapOf(
            "Default (auto from vendor)" to "Default",
        ),
        title = "MicroG package name",
        description = "Full package name of MicroG / GmsCore. Default uses org.microg.gms for org.microg, or <vendor>.android.gms otherwise.",
        required = true,
        validator = { it != null && (it.trim().equals("Default", ignoreCase = true) || VALID_PACKAGE_REGEX.matches(it.trim())) },
    )

    val redirectAccountTypeOption = booleanOption(
        key = "redirectAccountType",
        default = true,
        title = "Redirect Google account type",
        description = "Replaces exact \"com.google\" string literals with the MicroG vendor ID so AccountManager targets MicroG accounts.",
        required = false,
    )

    val bypassAvailabilityOption = booleanOption(
        key = "bypassAvailabilityChecks",
        default = true,
        title = "Bypass availability checks",
        description = "Stubs GooglePlayServicesUtilLight availability checks (when present) so the app treats Play Services as available instead of failing or crashing.",
        required = false,
    )

    val patchManifestOption = booleanOption(
        key = "patchManifest",
        default = true,
        title = "Patch AndroidManifest.xml",
        description = "Redirects known GMS permissions, intent actions, C2DM categories, and provider authorities in AndroidManifest.xml, and adds a <queries> entry for MicroG on Android 11+.",
        required = false,
    )

    val addSpoofingMetaOption = booleanOption(
        key = "addSpoofingMetadata",
        default = true,
        title = "Add MicroG spoofing metadata",
        description = "Declares <gmsPkg>.SPOOFED_PACKAGE_NAME, <gmsPkg>.SPOOFED_PACKAGE_SIGNATURE (lowercase SHA-1), and <gmsPkg>.MICROG_PACKAGE_NAME metadata required by MicroG-RE.",
        required = false,
    )

    val fixAccountPickerOption = booleanOption(
        key = "fixAccountPicker",
        default = true,
        title = "Use Android system account picker",
        description = "Redirects Play Services AccountPicker CHOOSE_ACCOUNT intents to Android's built-in ChooseTypeAndAccountActivity so cloud/Drive login never crashes with ActivityNotFoundException.",
        required = false,
    )

    val spoofedSigOption = stringOption(
        key = "spoofedPackageSignature",
        default = "",
        title = "Spoofed package signature (optional)",
        description = "Original APK signing certificate SHA-1 hex string (40 hex chars; colons allowed). Leave blank to extract it automatically from the APK.",
        required = false,
        validator = { it.isNullOrBlank() || normalizeSignatureSha1(it) != null },
    )

    execute {
        val logger = Logger.getLogger("MicroGBypassPatch")
        val vendor = gmsVendorOption.value?.trim().takeUnless { it.isNullOrEmpty() } ?: "app.revanced"
        val gmsPkg = resolveGmsPackageName(vendor, gmsPackageOption.value ?: "Default")
        val originalPackage = packageMetadata.packageName

        logger.info("Redirecting Play Services references: $originalPackage -> $gmsPkg (vendor=$vendor)")

        // 1. Rewrite DEX string literals (GMS/C2DM/GSF package & optional exact "com.google").
        val replacements = mutableListOf(
            string(GmsConstants.GMS_PACKAGE_NAME) to gmsPkg,
            string("com.google.android.c2dm.intent.RECEIVE") to "$vendor.android.c2dm.intent.RECEIVE",
            string("com.google.android.c2dm.intent.REGISTRATION") to "$vendor.android.c2dm.intent.REGISTRATION",
            string("com.google.android.c2dm.intent.REGISTER") to "$vendor.android.c2dm.intent.REGISTER",
            string("com.google.android.c2dm.permission.RECEIVE") to "$vendor.android.c2dm.permission.RECEIVE",
            string("com.google.android.c2dm.permission.SEND") to "$vendor.android.c2dm.permission.SEND",
            string("content://com.google.settings/partner") to "content://$vendor.settings/partner",
            string("content://com.google.android.gsf.gservices") to "content://$vendor.android.gsf.gservices",
        )
        if (redirectAccountTypeOption.value != false) {
            replacements.add(string(GmsConstants.GOOGLE_ACCOUNT_TYPE) to vendor)
        }
        val replacedCount = replaceStrings(replacements)
        logger.info("Replaced $replacedCount GMS/MicroG string literal(s).")

        // 2. Patch static final String fields whose initial value equals "com.google" or GMS package.
        if (redirectAccountTypeOption.value != false) {
            val targets = ArrayList<com.android.tools.smali.dexlib2.iface.ClassDef>()
            classDefForEach { classDef ->
                val hit = classDef.staticFields.any { f ->
                    val v = (f.initialValue as? StringEncodedValue)?.value ?: return@any false
                    v == GmsConstants.GOOGLE_ACCOUNT_TYPE || v == GmsConstants.GMS_PACKAGE_NAME
                }
                if (hit) targets.add(classDef)
            }
            for (cls in targets) {
                val mutable = mutableClassDefBy(cls)
                for (field in mutable.staticFields) {
                    val strVal = (field.initialValue as? StringEncodedValue)?.value ?: continue
                    val nextVal = when (strVal) {
                        GmsConstants.GOOGLE_ACCOUNT_TYPE -> vendor
                        GmsConstants.GMS_PACKAGE_NAME -> gmsPkg
                        else -> continue
                    }
                    field.initialValue = MutableStringEncodedValue(ImmutableStringEncodedValue(nextVal))
                }
            }
        }

        // 3. Apply AccountManager Android 8+ fallback & optional Play Services availability bypass.
        if (bypassAvailabilityOption.value != false) {
            AccountManagerFallbackPatch.apply(vendor, logger)
        }

        // 3b. Redirect Play Services CHOOSE_ACCOUNT picker to Android's built-in ChooseTypeAndAccountActivity.
        if (fixAccountPickerOption.value != false) {
            AccountManagerFallbackPatch.patchAccountPicker(logger)
        }

        // 4. Patch AndroidManifest.xml (single open/close via .use{}).
        val doManifest = patchManifestOption.value != false
        val doMeta = addSpoofingMetaOption.value != false
        if (doManifest || doMeta) {
            val certSha1 = if (doMeta) {
                normalizeSignatureSha1(spoofedSigOption.value)
                    ?: runCatching { extractSigningCertSha1(packageMetadata.signingCertificates) }.getOrNull()
            } else {
                null
            }

            resourceXml("AndroidManifest.xml").use { manifest ->
                val root = manifest.root

                if (doManifest) {
                    for (perm in root.elements("uses-permission")) {
                        val name = perm.attribute("android:name") ?: continue
                        val updated = rewriteGmsString(name, vendor, gmsPkg)
                        if (updated != name) perm.setAttribute("android:name", updated)
                    }
                    for (perm in root.elements("permission")) {
                        val name = perm.attribute("android:name") ?: continue
                        val updated = rewriteGmsString(name, vendor, gmsPkg)
                        if (updated != name) perm.setAttribute("android:name", updated)
                    }

                    // Ensure <queries><package android:name="<gmsPkg>"/></queries> exists on Android 11+.
                    val existingQueries = root.elements("queries").firstOrNull()
                    val hasGmsQuery = root.elements("queries").any { q ->
                        q.elements("package").any { it.attribute("android:name") == gmsPkg }
                    }
                    if (!hasGmsQuery) {
                        val queriesEl = existingQueries ?: root.appendChild("queries")
                        queriesEl.appendChild("package") {
                            setAttribute("android:name", gmsPkg)
                        }
                    }

                    val app = root.elements("application").firstOrNull()
                    if (app != null) {
                        for (tag in listOf("activity", "service", "receiver", "provider")) {
                            for (comp in app.elements(tag)) {
                                comp.attribute("android:permission")?.let { p ->
                                    val np = rewriteGmsString(p, vendor, gmsPkg)
                                    if (np != p) comp.setAttribute("android:permission", np)
                                }
                                if (tag == "provider") {
                                    comp.attribute("android:authorities")?.let { auth ->
                                        val updated = auth.split(";").joinToString(";") { part ->
                                            rewriteGmsString(part.trim(), vendor, gmsPkg)
                                        }
                                        if (updated != auth) comp.setAttribute("android:authorities", updated)
                                    }
                                }
                                for (intent in comp.elements("intent-filter")) {
                                    for (action in intent.elements("action")) {
                                        action.attribute("android:name")?.let { a ->
                                            val na = rewriteGmsString(a, vendor, gmsPkg)
                                            if (na != a) action.setAttribute("android:name", na)
                                        }
                                    }
                                    for (cat in intent.elements("category")) {
                                        cat.attribute("android:name")?.let { c ->
                                            val nc = rewriteGmsString(c, vendor, gmsPkg)
                                            if (nc != c) cat.setAttribute("android:name", nc)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if (doMeta) {
                    val app = root.elements("application").firstOrNull()
                    if (app != null) {
                        val spoofedPkgKey = "$gmsPkg.${GmsConstants.MICROG_METADATA_SPOOFED_PKG}"
                        val microgPkgKey = "$gmsPkg.${GmsConstants.MICROG_METADATA_PKG}"
                        val spoofedSigKey = "$gmsPkg.${GmsConstants.MICROG_METADATA_SPOOFED_SIG}"
                        setOrAppendMetaData(app, spoofedPkgKey, originalPackage)
                        setOrAppendMetaData(app, microgPkgKey, gmsPkg)
                        if (!certSha1.isNullOrEmpty()) {
                            setOrAppendMetaData(app, spoofedSigKey, certSha1)
                            logger.info("Embedded $spoofedPkgKey=$originalPackage and $spoofedSigKey=$certSha1")
                        } else {
                            logger.warning("Could not extract original APK SHA-1 for $spoofedSigKey; set spoofedPackageSignature manually if OAuth/Drive token calls fail.")
                        }
                    }
                }
            }
        }
    }
}
