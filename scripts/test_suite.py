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
    assert len(kt_files) == 21, f"Expected 21 Kotlin patch files, got {len(kt_files)}"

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

    java_files = sorted((ROOT / "patches/src/main/java").rglob("*.java"))
    ext_java_files = sorted((ROOT / "extensions").rglob("*.java"))
    assert len(java_files) == 1, f"Expected 1 patch Java file, got {len(java_files)}"
    assert len(ext_java_files) == 1, f"Expected 1 extension Java file, got {len(ext_java_files)}"
    print(f"[PASS] {len(kt_files)} Kotlin + {len(java_files)} patch Java + {len(ext_java_files)} extension Java source files passed hygiene checks")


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
