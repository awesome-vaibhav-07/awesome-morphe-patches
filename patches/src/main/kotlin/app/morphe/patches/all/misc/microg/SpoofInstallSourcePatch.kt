package app.morphe.patches.all.misc.microg

import app.morphe.patcher.patch.patch
import app.morphe.patcher.patch.stringOption
import io.github.universalmicrog.patches.all.misc.microg.AccountManagerFallbackPatch
import java.util.logging.Logger

private val INSTALLER_PKG_REGEX = Regex("^[a-z]\\w*(\\.[a-z]\\w*)+$")

@Suppress("unused")
val spoofInstallSourcePatch = patch(
    name = "Spoof install source",
    description = "Makes the app think it was installed from a specific store (default: Google Play). Useful when an app blocks features or shows errors because it detects it was not installed from the Play Store.",
    default = false,
) {
    category("MicroG & Compatibility")

    val installerOption = stringOption(
        key = "installerPackageName",
        default = "com.android.vending",
        values = linkedMapOf(
            "Google Play Store" to "com.android.vending",
            "Samsung Galaxy Store" to "com.sec.android.app.samsungapps",
            "Huawei AppGallery" to "com.huawei.appmarket",
            "Amazon Appstore" to "com.amazon.venezia",
            "Xiaomi GetApps" to "com.xiaomi.mipicks",
            "F-Droid" to "org.fdroid.fdroid",
        ),
        title = "Store to impersonate",
        description = "Most apps only check for the Google Play Store, so the default is usually correct.",
        required = true,
        validator = { it.isNullOrEmpty() || INSTALLER_PKG_REGEX.matches(it) },
    )

    execute {
        val installer = installerOption.value?.trim().takeUnless { it.isNullOrEmpty() } ?: "com.android.vending"
        AccountManagerFallbackPatch.patchInstallSource(
            installer,
            Logger.getLogger("SpoofInstallSourcePatch"),
        )
    }
}
