"""Regression tests for portable packaging and opt-in preflight."""

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_release_workflows import PREFLIGHT, python_functions


CONFIG = python_functions("portable-release.yml", "inputs")
PACKAGE = python_functions("portable-release.yml", "prepare")
ASSEMBLE = python_functions("portable-release.yml", "assemble")
DRAFT = python_functions("portable-release.yml", "publish")


class PortableTests(unittest.TestCase):
    def test_validate_architectures(self):
        for value in (["AnyCPU"], ["x86", "x64"]):
            self.assertEqual(CONFIG["validate"](value, "1.2.3", "build-only", "My App", "App.exe"), value)
        for value in ([], ["x86", "x86"], ["../x64"], "AnyCPU", [3]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                CONFIG["validate"](value, "1.2.3", "build-only", "My App", "App.exe")
        for version in ("1.2", "1.2.3.0", "v1.2.3"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                CONFIG["validate"](["AnyCPU"], version, "draft", "My App", "App.exe")

    def test_portable_preflight_preserves_installer_requirement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "CHANGELOG.md").write_text("## v1.2.3\n- Change\n", encoding="utf-8")
            env = dict(GITHUB_WORKSPACE=str(root), CHANGELOG_PATH="CHANGELOG.md", INSTALLER_ARCHIVE="",
                       PORTABLE_ONLY="true", REPLACE_APP_PAYLOAD="false", MODE="build-only", EXECUTABLE="App.exe",
                       VERSION_SOURCE="", GITHUB_OUTPUT=str(root / "output"), GITHUB_STEP_SUMMARY=str(root / "summary"))
            with patch.dict(os.environ, env):
                PREFLIGHT["main"]()
                self.assertEqual((root / "output").read_text().strip(), "version=1.2.3")
                with patch.dict(os.environ, PORTABLE_ONLY="false"), self.assertRaisesRegex(ValueError, "Installer source archive is required"):
                    PREFLIGHT["main"]()
                with patch.dict(os.environ, INSTALLER_ARCHIVE="unexpected.zip"), self.assertRaisesRegex(ValueError, "Portable preflight"):
                    PREFLIGHT["main"]()
                with patch.dict(os.environ, REPLACE_APP_PAYLOAD="true"), self.assertRaisesRegex(ValueError, "Portable preflight"):
                    PREFLIGHT["main"]()

    def test_package_version_and_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "release-work"
            app = work / "application"
            app.mkdir(parents=True)
            (app / "App.exe").write_bytes(b"binary")
            (app / "App.pdb").write_bytes(b"symbols")
            (app / "settings.xml").write_text("<settings/>", encoding="utf-8")
            (root / "CHANGELOG.md").write_text("## v1.2.3\n- Change\n", encoding="utf-8")
            env = dict(GITHUB_WORKSPACE=str(root), RUNNER_TEMP=str(root), FILE_VERSION="1.2.3.0",
                       EXPECTED_VERSION="1.2.3", CHANGELOG_PATH="CHANGELOG.md", ASSET_PREFIX="My App",
                       ARCHITECTURE="AnyCPU", REMOVE_DOTNET_DEVELOPMENT_FILES="true", GITHUB_OUTPUT=str(root / "output"))
            with patch.dict(os.environ, env):
                PACKAGE["main"]()
            import zipfile
            with zipfile.ZipFile(work / "assets" / "My App 1.2.3 AnyCPU PORTABLE.zip") as archive:
                self.assertEqual(sorted(archive.namelist()), ["App.exe", "settings.xml"])

    def make_part(self, root, arch, notes="- Change\n"):
        part = root / f"portable-part-{arch}"
        (part / "assets").mkdir(parents=True)
        (part / "metadata").mkdir()
        name = f"My App 1.2.3 {arch} PORTABLE.zip"
        (part / "assets" / name).write_bytes(b"archive")
        for file in ("FILE-INVENTORY.json", "SBOM.spdx.json"):
            (part / "metadata" / file).write_text("{}", encoding="utf-8")
        (part / "metadata" / "VIRUSTOTAL.json").write_text(json.dumps({"name": name, "status": "not-configured"}), encoding="utf-8")
        (part / "release-notes.md").write_text(notes, encoding="utf-8")
        files = sorted(p for p in part.rglob("*") if p.is_file())
        (part / "SHA256SUMS.txt").write_text("".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(part).as_posix()}\n" for p in files), encoding="utf-8")
        return part

    def test_assemble_single_flat_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Match the layout produced by download-artifact when only one artifact matches.
            part = self.make_part(root, "AnyCPU")
            parts = part.rename(root / "parts")
            preview = root / "preview"
            body = ASSEMBLE["assemble"](parts, preview, ["AnyCPU"], "1.2.3", "My App")
            self.assertEqual(sorted(p.name for p in (preview / "assets").iterdir()),
                             ["My App 1.2.3 AnyCPU PORTABLE.zip"])
            self.assertIn("not configured", body)
            self.assertTrue((preview / "metadata/AnyCPU/SBOM.spdx.json").is_file())
            self.assertTrue((preview / "SHA256SUMS.txt").is_file())

    def test_reject_invalid_flat_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parts = self.make_part(root, "x86").rename(root / "parts")
            # A flat artifact cannot satisfy a multi-architecture request.
            with self.assertRaisesRegex(ValueError, "missing architecture"):
                ASSEMBLE["assemble"](parts, root / "preview1", ["x86", "x64"], "1.2.3", "My App")
            # A flat artifact must contain the expected architecture's ZIP.
            with self.assertRaisesRegex(ValueError, "Unexpected package contents"):
                ASSEMBLE["assemble"](parts, root / "preview2", ["AnyCPU"], "1.2.3", "My App")
            # The same checksum validation applies to the flat layout.
            (parts / "assets/My App 1.2.3 x86 PORTABLE.zip").write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                ASSEMBLE["assemble"](parts, root / "preview3", ["x86"], "1.2.3", "My App")
            # Reject unknown top-level content instead of silently ignoring it.
            (parts / "unexpected.txt").write_text("extra", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing architecture"):
                ASSEMBLE["assemble"](parts, root / "preview4", ["x86"], "1.2.3", "My App")

    def test_assemble_multiple_architectures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parts = root / "parts"
            self.make_part(parts, "x86")
            self.make_part(parts, "x64")
            preview = root / "preview"
            body = ASSEMBLE["assemble"](parts, preview, ["x86", "x64"], "1.2.3", "My App")
            self.assertEqual(sorted(p.name for p in (preview / "assets").iterdir()),
                             ["My App 1.2.3 x64 PORTABLE.zip", "My App 1.2.3 x86 PORTABLE.zip"])
            self.assertIn("not configured", body)
            self.assertTrue((preview / "metadata/x64/SBOM.spdx.json").is_file())
            self.assertTrue((preview / "SHA256SUMS.txt").is_file())

    def test_reject_tampered_or_missing_parts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parts = root / "parts"
            part = self.make_part(parts, "x86")
            with self.assertRaisesRegex(ValueError, "missing architecture"):
                ASSEMBLE["assemble"](parts, root / "preview", ["x86", "x64"], "1.2.3", "My App")
            (part / "assets/My App 1.2.3 x86 PORTABLE.zip").write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                ASSEMBLE["assemble"](parts, root / "preview2", ["x86"], "1.2.3", "My App")

    def test_draft_rechecks_duplicate_version(self):
        with patch.dict(os.environ, VERSION="1.2.3", GITHUB_REPOSITORY="Owner/Repo", GH_TOKEN="test-token"):
            with patch.dict(DRAFT, existing_versions=lambda repo, token: {"1.2.3"}):
                with self.assertRaisesRegex(ValueError, "already exists"):
                    DRAFT["main"]()
