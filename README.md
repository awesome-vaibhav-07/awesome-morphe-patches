# Awesome Morphe Patches

<p align="center">
  <strong>All-in-one universal <a href="https://github.com/MorpheApp/morphe-patcher">Morphe</a> patch suite combining MicroG redirection, install source spoofing, Country Restriction Bypasser, APK cloning, package renaming, and adaptive app icon &amp; label customization.</strong>
</p>

<p align="center">
  <img alt="Release" src="https://img.shields.io/badge/Version-1.3.0-2D5BA8?style=flat-square" />
  <img alt="Morphe Patcher" src="https://img.shields.io/badge/Morphe%20Patcher-2.9.0-6E56CF?style=flat-square" />
  <img alt="Patches" src="https://img.shields.io/badge/Universal%20Patches-8-00B894?style=flat-square" />
  <img alt="License" src="https://img.shields.io/badge/License-GPLv3-blue?style=flat-square" />
</p>

> **Patch Bundle By Awesome Vaibhav**

---

## Add to Morphe Manager

<a href="https://morphe.software/add-source?github=awesome-vaibhav-07/awesome-morphe-patches">
  <img src=".github/assets/add-to-morphe.svg" alt="Add to Morphe" height="48">
</a>

Or manually add this URL in Morphe Manager under **Patch Sources**:

```text
https://github.com/awesome-vaibhav-07/awesome-morphe-patches
```

1. Open **Morphe Manager** and add the repository URL above under **Patch Sources** (or import `patches-1.3.0.mpp` from [Releases](https://github.com/awesome-vaibhav-07/awesome-morphe-patches/releases/latest)).
2. Select any target Android APK.
3. Enable the patches you need (all 8 universal patches default to `false` per Morphe guidelines).
4. Tap **Patch**, then install.

---

## Included Patches (8 Universal Patches)

| Patch | Category | Highlights |
| --- | --- | --- |
| **App Integrity Guard** | App Hardening & Defense | Open-source defensive self-protection injected into `Application.onCreate()` and launcher/multi-point Activities (`IntegrityGuard.java` compiled as `integrity_guard.mpe`). Verifies signing certificate SHA-256, package name, optional store installer, `FLAG_DEBUGGABLE`, and optional debugger attachment, with XOR-masked constants and `warn` / `dialog` / `exit` response modes. |
| **Universal Screenshot & Screen Recording Bypasser** | Region & Privacy | Multidex static analyzer & verified bytecode patcher for `Window.setFlags`, `Window.addFlags`, `WindowManager.LayoutParams.flags`, `SurfaceView.setSecure`, `Activity.setRecentsScreenshotEnabled` (API 33+), `Activity.registerScreenCaptureCallback` (API 34+), and `WindowManager.addScreenRecordingCallback` (API 35+). Preserves unrelated window flags and honestly reports Widevine/MediaDrm hardware-buffer limits. |
| **Redirect Play Services to MicroG** | MicroG & Compatibility | From [universal-microg-morphe-patches](https://github.com/awesome-vaibhav-07/universal-microg-morphe-patches). Redirects GMS permissions, actions, providers, package references, `<queries>`, `AccountManager` Android 8+ fallback, availability checks, and automatic `SPOOFED_PACKAGE_SIGNATURE` SHA-1 metadata. |
| **Spoof install source** | MicroG & Compatibility | Makes the app think it was installed from Google Play Store, Galaxy Store, AppGallery, Amazon Appstore, Xiaomi GetApps, or F-Droid. |
| **Country Restriction Bypasser** | Region & Privacy | From [country-restriction-bypasser](https://github.com/awesome-vaibhav-07/country-restriction-bypasser) (`v1.0.2`). Analyses DEX & resources across **249 ISO 3166-1 countries**, applies targeted register-safe spoofing (dual-SIM `TelephonyManager`, `SubscriptionInfo`, `CountryDetector`, `SystemProperties`, `Locale`, `TimeZone`, `Currency`), and honestly flags server-side blocks (`451`/`471`/`472`, IP geo, Play Integrity, Billing). |
| **Clone APK** | Cloning & Identity | Install a second copy alongside the original using a suffix (`.clone`, `.alt`, `.work`, `.copy`, `.v2`) or custom package name. Isolates provider authorities, custom permissions, intent actions, and recents task affinities, and appends ` (Clone)` (or sets a custom label). |
| **Change package name** | Cloning & Identity | Rename an app to any valid custom Android package ID while preserving fully qualified component class names so relative `.MainActivity` entries never fail with `ClassNotFoundException`. |
| **Change app icon & label** | Cloning & Identity | Customize Android 8+ adaptive launcher icons with 8 built-in themed presets (`Liquid Glass Cobalt`, `AMOLED Midnight`, `Emerald Privacy`, `Sunset Amber`, `Crimson Clone`, `Violet Stealth`, `Slate Minimal`, `Keep original`), optional custom `#RRGGBB`/`#AARRGGBB` background & vector foreground tint, and optional custom home-screen label. |

> [!NOTE]
> **Server-side limits:** `Country Restriction Bypasser` only modifies client-side region signals. It cannot bypass restrictions enforced exclusively by a remote server via your public IP address, HTTP geo-block status codes (`403`/`451`/`471`/`472`), Play Integrity, Play Billing country, or DRM license servers.
>
> **High-assurance app protection (Defense in Depth):** No client-side check can make an APK 100% unmodifiable. `App Integrity Guard` raises the bar against casual repackaging, cloning, and debugging; for maximum protection on your own apps, combine it with **R8/ProGuard obfuscation**, **Google Play Automatic Integrity Protection** (in Play Console), and **server-verified Play Integrity API** attestation.

---

## Companion UI

Includes the offline Material 3 + Liquid Glass analyzer & country selector UI in [companion-ui/index.html](companion-ui/index.html) (`Select APK → Analyse → Select Country → Report → Export Config & Morphe CLI Command`).

## Building Locally

Requires JDK 21 and internet access for Gradle/Morphe dependencies (or push a `v*` tag to trigger `.github/workflows/release.yml`):

```bash
./gradlew :patches:buildAndroid :patches:generatePatchesList
```

To run structural & dataset checks:

```bash
python3 scripts/test_suite.py
```

## Project Layout

```text
awesome-morphe-patches/
├── .github/
│   ├── assets/add-to-morphe.svg
│   └── workflows/
│       ├── build.yml
│       └── release.yml
├── patches/src/main/
│   ├── java/io/github/universalmicrog/patches/all/misc/microg/
│   │   └── AccountManagerFallbackPatch.java
│   └── kotlin/
│       ├── util/PatchListGenerator.kt
│       └── app/morphe/patches/all/misc/
│           ├── microg/          # MicroGBypassPatch, SpoofInstallSourcePatch, GmsConstants
│           ├── country/         # Country Restriction Bypasser (7 files, 249 countries)
│           ├── cloning/         # PackageRenameEngine, CloneApkPatch, ChangePackageNamePatch
│           └── icon/            # IconPresets, ChangeAppIconPatch
├── companion-ui/
│   ├── countries.json
│   └── index.html
├── scripts/
│   └── test_suite.py
├── patches-bundle.json
└── patches-list.json          # Auto-generated by ./gradlew :patches:generatePatchesList
```
