package app.morphe.patches.all.misc.microg

/**
 * Shared GMS/MicroG identifiers and manifest prefix tables.
 */
object GmsConstants {
    const val GMS_PACKAGE_NAME = "com.google.android.gms"
    const val GSF_PACKAGE_NAME = "com.google.android.gsf"
    const val VENDING_PACKAGE_NAME = "com.android.vending"
    const val C2DM_PACKAGE = "com.google.android.c2dm"
    const val GOOGLE_ACCOUNT_TYPE = "com.google"

    val GMS_PERMISSION_PREFIXES = listOf(
        "com.google.android.gms.permission.",
        "com.google.android.c2dm.permission.",
        "com.google.android.googleapps.permission.",
    )

    val GMS_ACTION_PREFIXES = listOf(
        "com.google.android.c2dm.intent.",
        "com.google.android.gms.auth.",
        "com.google.android.gms.gcm.",
    )

    val GMS_PROVIDER_AUTHORITY_PREFIXES = listOf(
        "com.google.android.gms.",
        "com.google.settings",
        "com.google.android.gsf.",
    )

    val MICROG_METADATA_SPOOFED_PKG = "SPOOFED_PACKAGE_NAME"
    val MICROG_METADATA_PKG = "MICROG_PACKAGE_NAME"
    val MICROG_METADATA_SPOOFED_SIG = "SPOOFED_PACKAGE_SIGNATURE"
}
