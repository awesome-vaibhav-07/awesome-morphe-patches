# Ads Removal & Signature Verification Spoof — Architecture, Compatibility & Limitations

Both patches are universal Morphe Patcher `2.9.0` patches (`default = false`) that can be selected independently, together, or alongside any other patch in this bundle.

---

## 1. Ads Removal

- **Patch Name:** `Ads Removal`
- **Category:** `Customization & Ad Blocking`
- **Source Files:** `patches/src/main/kotlin/app/morphe/patches/all/misc/ads/`
  - `AdsModels.kt`
  - `AdsAnalyzer.kt`
  - `AdsPatcher.kt`
  - `AdsReportWriter.kt`
  - `AdsRemovalPatch.kt`

### What It Handles

| Area | Mechanism | Safety Guarantee |
| --- | --- | --- |
| Third-party ad SDKs | Neutralizes `init` / `load` / `loadAd` / `loadAds` / `show` / `play` / `cache` call sites for Google AdMob / Ad Manager, Meta Audience Network, AppLovin MAX, Unity Ads, ironSource / LevelPlay, Vungle / Liftoff, Pangle, InMobi, Chartboost, Start.io / StartApp, Mintegral, and Yandex Mobile Ads. | Never deletes SDK classes/methods; only replaces void or single-word primitive invoke sites (replacing trailing `move-result` with `0`). Non-void object returns are skipped and reported to prevent NPEs. |
| Rewarded video ads | Controlled by `suppressRewardedAds` (default `false`). | Preserved by default so features or downloads gated behind reward callbacks do not stall. |
| XML ad containers | Scans binary AXML `res/layout*/*.xml` via `ResourceXml` and sets known ad container views to `0dp` / `0dp` / `visibility="gone"`. | Preserves `android:id` and layout hierarchy so `findViewById` and ViewBinding never crash. |
| Ad manifest components & flags | Sets `android:enabled="false"` on known ad-only activities/services/receivers, sets ad measurement meta-data flags (`DELAY_APP_MEASUREMENT_INIT=true`, etc.), and flips explicit ad-only `res/values/bools.xml` flags to `false`. | Never removes `com.google.android.gms.ads.APPLICATION_ID` meta-data. |
| Ad-only WebView URLs | Neutralizes `WebView.loadUrl` / `loadDataWithBaseURL` calls whose literal URL strictly matches known ad-serving hostnames (`pagead2.googlesyndication.com`, `googleads.g.doubleclick.net`, `pubads.g.doubleclick.net`, `ad.doubleclick.net`, `tpc.googlesyndication.com`, `adservice.google.com`, `ads.inmobi.com`, `ads.mopub.com`). | Never modifies OAuth, CDN, video streaming, or general WebViews. |
| Advertising ID permissions | Opt-in (`removeAdIdPermission`, default `false`). Removes `com.google.android.gms.permission.AD_ID` and `ACCESS_ADSERVICES_*` permissions. | Optional to avoid breaking apps expecting the permission declaration. |

### Known Limitations

- Server-rendered / native feed promotional cards (`is_sponsored`, `sponsored_content`, etc.) are **reported only** (`UNSUPPORTED`) rather than stripped blindly.
- Dynamic/reflected mediation wrappers or custom in-house ad servers may still send requests unless explicitly targeted by an app-specific patch.
- UMP GDPR consent dialogs are left untouched so startup consent callbacks do not stall.

---

## 2. Signature Verification Spoof

- **Patch Name:** `Signature Verification Spoof`
- **Category:** `Compatibility & Modification`
- **Source Files:** `patches/src/main/kotlin/app/morphe/patches/all/misc/signature/`
  - `SignatureModels.kt`
  - `SignatureAnalyzer.kt`
  - `SignatureBytecodePatcher.kt`
  - `SignatureReportWriter.kt`
  - `SignatureSpoofPatch.kt`

### What It Handles

| Area | Mechanism | Android API Support |
| --- | --- | --- |
| Original certificate extraction | Reads `packageMetadata.signingCertificates` across V3.1, V3, V2, and fallback schemes; detects multi-signer APKs and V3/V3.1 rotation history. Supports optional Base64/PEM/hex DER `customCertificateOverride`. | All (patch-time) |
| `Signature.hashCode()` | Returns exact `Arrays.hashCode(originalCertDer)` in signature-check context. | API 1+ |
| `Signature.toCharsString()` | Returns exact lowercase hex DER string matching AOSP `Signature.toCharsString()`. | API 1+ |
| `Signature.toByteArray()` | Replaces invocation with `android.util.Base64.decode("<b64>", NO_WRAP)` when an unused local register (`v0`–`v15`) exists in the method; automatically handles downstream `MessageDigest` (SHA-1/SHA-256/MD5), `Arrays.equals`, and `CertificateFactory`. Falls back to replacing `Base64.encodeToString(sig.toByteArray(), flags)` when no unused local register is available. | API 8+ |
| `SigningInfo` flags | Matches `hasMultipleSigners()` and `hasPastSigningCertificates()` to the original APK's signing metadata. | API 28+ |
| `PackageManager.hasSigningCertificate()` | Overrides self-scoped checks to `true` while skipping checks targeting third-party packages. | API 28+ |
| Native `.so` inspection | Bounded read (up to 2 MB per `.so`) detecting signature-check markers (`getPackageInfo`, `GET_SIGNATURES`, `signingInfo`, `APK Sig Block 42`, `META-INF/`, `pairip`). Reported as `NATIVE_MANUAL_REVIEW` without modifying binaries. | All |

### Preserved Security & Known Limitations

- **Third-party package checks preserved:** Checks targeting packages such as `com.google.android.gms`, `com.android.vending`, `com.facebook.katana`, etc. are skipped when `preserveThirdPartyChecks` is enabled (default `true`).
- **TLS Certificate Pinning preserved:** `okhttp3.CertificatePinner` is detected and explicitly left unmodified.
- **Not bypassable locally:** Server-side certificate validation, Android Hardware Key Attestation (`KeyGenParameterSpec.Builder.setAttestationChallenge`), Google Play Integrity API, legacy SafetyNet `attest`, and PairIP licensing/integrity (`com.pairip.*`) are detected and honestly reported as `NOT BYPASSABLE (SERVER/HW)`.
- **No external runtime `.mpe` dependency:** All bytecode edits are self-contained Dalvik instructions; no extra DEX/runtime hook library is injected. Consequently, raw `PackageInfo.signatures` / `PackageInfo.signingInfo` reads that do not pass through `Signature.hashCode()`/`toCharsString()`/`toByteArray()` or `hasSigningCertificate()` (or direct `JarEntry.getCertificates()` / APK Signing Block v2/v3 parsers) are reported as `PARTIAL / INFORMATIONAL`.
- **Distinct from MicroG metadata:** Does not modify `SPOOFED_PACKAGE_NAME` / `SPOOFED_PACKAGE_SIGNATURE` (owned by `Redirect Play Services to MicroG`), so both patches compose without conflicts.

---

## 3. Compatibility & Verification Checklist

1. Run local static checks:
   ```bash
   python3 scripts/test_suite.py
   ```
2. Build `.mpp`, run D8 desugar + AnimalSniffer Android API 26 verification, and regenerate `patches-list.json`:
   ```bash
   ./gradlew :patches:buildAndroid :patches:generatePatchesList --no-daemon
   ```
3. On a test APK (with a valid test signing certificate):
   - Test `Ads Removal` independently.
   - Test `Signature Verification Spoof` independently.
   - Test both patches enabled together (and optionally alongside `Redirect Play Services to MicroG`, `Clone APK`, or `App Compressor`).
   - Verify manifest audit metadata (`morphe.ads_removal.*` and `morphe.signature_spoof.*`), logcat output, APK signature integrity (`apksigner verify`), launch stability, login, media playback, and downloads.
