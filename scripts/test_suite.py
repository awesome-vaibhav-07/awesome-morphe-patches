#!/usr/bin/env python3
"""Verification checks for Awesome Morphe Patches suite."""

import json
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_iso_country_data():
    countries = json.loads((ROOT / "companion-ui/countries.json").read_text(encoding="utf-8"))
    assert len(countries) == 249, f"Expected 249 countries, got {len(countries)}"
    kt = (ROOT / "patches/src/main/kotlin/app/morphe/patches/all/misc/country/CountryData.kt").read_text(encoding="utf-8")
    kt_codes = re.findall(r'CountryProfile\("([A-Z]{2})",', kt)
    assert len(kt_codes) == 249, f"CountryData.kt has {len(kt_codes)} entries"
    print("[PASS] ISO 3166-1 dataset verified (249 countries)")


def test_kotlin_and_java_hygiene():
    kt_files = sorted((ROOT / "patches/src/main/kotlin/app/morphe/patches").rglob("*.kt"))
    assert len(kt_files) == 36, f"Expected 36 Kotlin patch files, got {len(kt_files)}"

    patch_names = []

    for f in kt_files:
        text = f.read_text(encoding="utf-8")
        # Strip block comments, string literals, and line comments safely (don't eat "content://... {").
        stripped = re.sub(r'/\*[\s\S]*?\*/', '', text)
        stripped = re.sub(r'"(?:\\.|[^"\\])*"', '""', stripped)
        stripped = re.sub(r'//.*', '', stripped)
        assert stripped.count("{") == stripped.count("}"), f"Unbalanced braces in {f}"
        assert stripped.count("(") == stripped.count(")"), f"Unbalanced parens in {f}"
        assert "app.morphe.patcher.patch.document" not in text, f"Forbidden document() in {f}"
        # Every resourceXml / resourceXmlOrNull must be closed with .use {
        for m in re.finditer(r'\bresourceXml(?:OrNull)?\([^)]*\)\s*\??\.\s*(\w+)', stripped):
            assert m.group(1) == "use", f"Unclosed resourceXml call in {f}: {m.group(0)}"
        assert not re.findall(r'val\s+\w+\s*=\s*resourceXml(?:OrNull)?\(', stripped), f"Assigned unclosed resourceXml in {f}"
        # Universal patches must declare default = false
        if "val " in text and " = patch(" in text:
            assert "default = false" in text, f"Universal patch must declare default = false in {f.name}"
            nm = re.search(r'name\s*=\s*"([^"]+)"', text)
            assert nm, f"Missing patch name in {f.name}"
            patch_names.append(nm.group(1))
        # Guard against unverified/legacy XML node property
        assert ".root.name" not in text, f"Use XmlElement.tag instead of .name in {f.name}"

    assert len(patch_names) == len(set(patch_names)), f"Duplicate patch names detected: {patch_names}"
    assert "Ads Removal" in patch_names, "Missing Ads Removal patch"
    assert "Signature Verification Spoof" in patch_names, "Missing Signature Verification Spoof patch"
    assert "Screen Orientation Controller" in patch_names, "Missing Screen Orientation Controller patch"

    orient_models = (ROOT / "patches/src/main/kotlin/app/morphe/patches/all/misc/orientation/OrientationModels.kt").read_text(encoding="utf-8")
    expected_orientations = [
        "unspecified", "behind", "landscape", "portrait",
        "reverseLandscape", "reversePortrait", "sensorLandscape", "sensorPortrait",
        "userLandscape", "userPortrait", "sensor", "fullSensor",
        "user", "fullUser", "nosensor", "locked",
    ]
    for val in expected_orientations:
        assert f'"{val}"' in orient_models, f"Missing orientation value {val} in OrientationModels.kt"

    java_files = sorted((ROOT / "patches/src/main/java").rglob("*.java"))
    assert len(java_files) == 1, f"Expected 1 patch Java file, got {len(java_files)}"
    for jf in java_files:
        jtext = jf.read_text(encoding="utf-8")
        for jdoc in re.findall(r'/\*\*[\s\S]*?\*/', jtext):
            assert not re.search(r'<[a-zA-Z][a-zA-Z0-9_]*>', jdoc), f"Angle bracket in Javadoc in {jf.name}"
    print(f"[PASS] {len(kt_files)} Kotlin + {len(java_files)} Java source files passed hygiene checks ({len(patch_names)} unique patches)")


def test_companion_ui():
    for rel in ["companion-ui/index.html", "companion-ui/screenshot-bypasser.html"]:
        html = (ROOT / rel).read_text(encoding="utf-8")
        m = re.search(r"<script>([\s\S]*?)</script>", html)
        assert m, f"Missing script tag in {rel}"
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tmp:
            tmp.write(m.group(1))
            tmp_path = Path(tmp.name)
        try:
            subprocess.run(["node", "--check", str(tmp_path)], check=True)
        finally:
            tmp_path.unlink(missing_ok=True)
        print(f"[PASS] {rel} JS syntax valid ({len(html):,} bytes)")


def main():
    test_iso_country_data()
    test_kotlin_and_java_hygiene()
    test_companion_ui()
    print("\nAll Awesome Morphe Patches checks PASSED.")


if __name__ == "__main__":
    main()
