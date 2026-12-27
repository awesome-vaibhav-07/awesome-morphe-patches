# Screen Orientation Controller

Universal Morphe Patcher `2.9.0` patch that customizes an Android app's screen orientation by analysing and updating `AndroidManifest.xml`.

- **Patch Name:** `Screen Orientation Controller`
- **Category:** `Customization`
- **Patch Default:** `false` (all universal patches default to `false` per Morphe guidelines)
- **Default Orientation Option:** `fullUser`
- **Source Directory:** `patches/src/main/kotlin/app/morphe/patches/all/misc/orientation/`
  - `OrientationModels.kt`
  - `OrientationManifestEngine.kt`
  - `OrientationReportWriter.kt`
  - `ScreenOrientationControllerPatch.kt`

---

## Supported Orientation Values (All 16)

| Option | `android:screenOrientation` | Min API | Type |
| --- | --- | --- | --- |
| Unspecified | `unspecified` | 1 | Dynamic |
| Behind | `behind` | 1 | Dynamic |
| Landscape | `landscape` | 1 | Fixed |
| Portrait | `portrait` | 1 | Fixed |
| Reverse Landscape | `reverseLandscape` | 9 | Fixed |
| Reverse Portrait | `reversePortrait` | 9 | Fixed |
| Sensor Landscape | `sensorLandscape` | 9 | Fixed |
| Sensor Portrait | `sensorPortrait` | 9 | Fixed |
| User Landscape | `userLandscape` | 18 | Fixed |
| User Portrait | `userPortrait` | 18 | Fixed |
| Sensor | `sensor` | 1 | Dynamic |
| Full Sensor | `fullSensor` | 9 | Dynamic |
| User | `user` | 1 | Dynamic |
| Full User *(default)* | `fullUser` | 18 | Dynamic |
| No Sensor | `nosensor` | 1 | Dynamic |
| Locked | `locked` | 18 | Fixed |

---

## Configuration Options

- `screenOrientation` (default: `fullUser`) — Select any of the 16 exact AndroidManifest values.
- `applyToAllActivities` (default: `true`) — Update every `<activity>` declaration unless excluded.
- `includeActivityAliases` (default: `true`) — Also process `<activity-alias>` entries.
- `targetActivities` (default: `""`) — Comma/newline-separated Activity names (full name, `.RelativeName`, or short/obfuscated class name) when `applyToAllActivities` is `false`.
- `excludedActivities` (default: `""`) — Comma/newline-separated Activity names whose original `android:screenOrientation` state is preserved untouched.
- `onlyReplaceExisting` (default: `false`) — Only overwrite existing `android:screenOrientation` attributes instead of adding them where omitted.
- `skipTranslucentForFixed` (default: `true`) — Safety option preventing Android 8.0 (API 26) `IllegalStateException` crashes on translucent/dialog-themed Activities when a fixed orientation is selected.
- `backupManifest` (default: `true`) — Snapshots original Activity orientation states in memory before editing so changes roll back automatically if editing fails.
- `generateDetailedReport` (default: `true`) — Logs full analysis/modification/verification results and writes `morphe.screen_orientation.*` audit metadata.

---

## Safety, Verification & Known Limitations

- **Post-edit verification:** Re-opens `AndroidManifest.xml` after editing to verify every modified Activity has the expected `android:screenOrientation` value, zero duplicate attributes exist, and every excluded Activity retains its original state.
- **Runtime overrides:** Detects and logs `setRequestedOrientation(int)` call counts in DEX (read-only). Apps that force orientation dynamically at runtime can still override manifest values.
- **Android 16+ (API 36+) large screens:** Android 16 may ignore fixed orientation restrictions on large screens (`sw >= 600dp`) for apps targeting API 36+.
- **Android 8.0 (API 26) translucent Activities:** Fixed orientations on translucent/dialog Activities throw `IllegalStateException` on API 26; `skipTranslucentForFixed` skips them heuristically when enabled.
- **Split APKs & obfuscated AXML:** Apply to the **base split APK** (config splits do not contain `<activity>` declarations). APKs with intentionally malformed/obfuscated binary XML chunks (e.g. `Invalid chunk: NULL(0x0000)`) are reported clearly instead of corrupting the APK.
