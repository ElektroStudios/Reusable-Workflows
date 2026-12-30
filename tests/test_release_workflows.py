"""Regression checks for the reusable release workflow scripts."""

import io
import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


class UniqueKeyLoader(yaml.BaseLoader):
    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in result:
                raise ValueError(f"Duplicate YAML key: {key}")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def read_yaml(path):
    return yaml.load(path.read_text(encoding="utf-8-sig"), Loader=UniqueKeyLoader)


def script_steps(document):
    if "jobs" in document:
        for job in document["jobs"].values():
            yield from job.get("steps", [])
    elif "runs" in document:
        yield from document["runs"].get("steps", [])


def python_functions(workflow, step_id):
    document = read_yaml(WORKFLOWS / workflow)
    steps = [step for step in script_steps(document)
             if step.get("id") == step_id and step.get("shell") == "python"]
    if len(steps) != 1:
        raise AssertionError(f"Expected one Python step: {workflow}/{step_id}")
    namespace = {"__name__": "release_tests"}
    exec(compile(steps[0]["run"], workflow, "exec"), namespace)
    return namespace


PREFLIGHT = python_functions("release-preflight.yml", "validate")
PACKAGE = python_functions("inno-setup-release.yml", "prepare")


class WorkflowSyntaxTests(unittest.TestCase):
    def test_embedded_python_syntax(self):
        for path in WORKFLOWS.glob("*.yml"):
            for step in script_steps(read_yaml(path)):
                if step.get("shell") == "python":
                    with self.subTest(path=path.name, step=step.get("name")):
                        compile(step["run"], str(path), "exec")

    def test_embedded_powershell_syntax(self):
        paths = list(WORKFLOWS.glob("*.yml"))
        paths += list((ROOT / ".github" / "actions").rglob("action.yml"))
        paths += list((ROOT / "examples").glob("*.yml"))
        with tempfile.TemporaryDirectory() as directory:
            for index, path in enumerate(paths):
                for step_index, step in enumerate(script_steps(read_yaml(path))):
                    if step.get("shell") not in ("pwsh", "powershell"):
                        continue
                    with self.subTest(path=path.name, step=step.get("name")):
                        script = Path(directory) / f"{index}-{step_index}.ps1"
                        script.write_text(step["run"], encoding="utf-8")
                        env = dict(os.environ, RELEASE_TEST_SCRIPT=str(script))
                        result = subprocess.run(
                            ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                             "$tokens = $null; $errors = $null; "
                             "[void][System.Management.Automation.Language.Parser]::ParseFile("
                             "$env:RELEASE_TEST_SCRIPT, [ref]$tokens, [ref]$errors); "
                             "if ($errors.Count -gt 0) { $errors | Out-String; exit 1 }"],
                            env=env, capture_output=True, text=True, timeout=30)
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class PreflightTests(unittest.TestCase):
    def test_legacy_version_and_fenced_heading(self):
        text = "# Change Log\n~~~\n## v99.0\n~~~\n## v1.3 *(current)*\n- Fix\n"
        self.assertEqual(PREFLIGHT["version_from_heading"](text), "1.3.0")
        self.assertEqual(PREFLIGHT["changelog_section"](text, "1.3.0"), "- Fix\n")

    def test_duplicate_and_empty_changelog(self):
        for text in ("## v1.2\n- First\n## v1.2.0\n- Second\n",
                     "## v1.2\n### Fixes\n"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    PREFLIGHT["changelog_section"](text, "1.2.0")

    def test_case_insensitive_repository_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Docs").mkdir()
            (root / "Docs" / "CHANGELOG.md").touch()
            self.assertEqual(PREFLIGHT["resolve_repository_file"](root, "docs/changelog.md"),
                             root / "Docs" / "CHANGELOG.md")
            with self.assertRaises(ValueError):
                PREFLIGHT["resolve_repository_file"](root, "../outside.txt")

    def test_explicit_python_version_without_importing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "version.py").write_text(
                'raise RuntimeError("Do not import")\nAPP_VERSION = "1.2.3"\n', encoding="utf-8")
            with patch.dict(os.environ, VERSION_SOURCE="version.py", VERSION_VARIABLE="APP_VERSION"):
                self.assertEqual(PREFLIGHT["literal_source_version"](root, "App.exe"), "1.2.3")

    def test_literal_dotnet_file_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Source" / "App"
            source.mkdir(parents=True)
            (source / "App.vbproj").write_text(
                "<Project><PropertyGroup><AssemblyName>App</AssemblyName>"
                "<FileVersion>1.2.3.0</FileVersion></PropertyGroup></Project>", encoding="utf-8")
            with patch.dict(os.environ, VERSION_SOURCE=""):
                self.assertEqual(PREFLIGHT["literal_source_version"](root, "App.exe"), "1.2.3")

    def test_existing_versions_normalize_legacy_tags(self):
        payloads = [io.BytesIO(json.dumps([{"name": "v1.2"}, {"name": "other"}]).encode()),
                    io.BytesIO(json.dumps([{"tag_name": "2.3.4.0"}]).encode())]
        with patch("urllib.request.urlopen", side_effect=payloads):
            self.assertEqual(PREFLIGHT["existing_versions"]("Owner/Repo", "test-token"),
                             {"1.2.0", "2.3.4"})

    def test_installer_archive_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "installer.zip"
            script = b'#define Version "1.0.0"\r\n'
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("App.iss", script)
                archive.writestr("{tmp}/App.iss", script)
                archive.writestr("{app}/old.exe", b"legacy")
            PREFLIGHT["validate_archive"](path, "1.2.3", True)
            with self.assertRaises(ValueError):
                PREFLIGHT["validate_archive"](path, "1.2.3", False)
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr("../outside", b"invalid")
            with self.assertRaises(ValueError):
                PREFLIGHT["validate_archive"](path, "1.2.3", True)


class PackagingTests(unittest.TestCase):
    def test_filename_formats(self):
        for format_value, extension, expected in (
                ("{prefix} {version} SETUP.exe", ".exe", "My App 1.2.3 SETUP.exe"),
                ("{prefix} {version} PORTABLE.zip", ".zip", "My App 1.2.3 PORTABLE.zip"),
                ("{prefix} {version} INNO-SOURCE.zip", ".zip", "My App 1.2.3 INNO-SOURCE.zip")):
            self.assertEqual(PACKAGE["format_filename"](format_value, "My App", "1.2.3", extension),
                             expected)
        with self.assertRaises(ValueError):
            PACKAGE["format_filename"]("../{prefix}.zip", "My App", "1.2.3", ".zip")

    def test_cleanup_and_zip_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = root / "app"
            app.mkdir()
            (app / "App.exe").write_bytes(b"binary")
            (app / "App.pdb").write_bytes(b"symbols")
            (app / "App.xml").write_text("<doc/>", encoding="utf-8")
            (app / "settings.xml").write_text("<settings/>", encoding="utf-8")
            PACKAGE["remove_development_files"](app)
            destination = root / "application.zip"
            PACKAGE["write_application_zip"](app, destination)
            with zipfile.ZipFile(destination) as archive:
                self.assertEqual(sorted(archive.namelist()), ["App.exe", "settings.xml"])

    def test_preflight_and_package_changelog_semantics_agree(self):
        text = "## v2.1 (2026) *(current)*\n#### Improvements\n- Change\n## v2.0\n- Old\n"
        version = PREFLIGHT["version_from_heading"](text)
        self.assertEqual(PREFLIGHT["changelog_section"](text, version),
                         PACKAGE["changelog_section"](text, version))

 
class VirusTotalConfigurationTests(unittest.TestCase):
    def test_missing_required_key_fails(self):
        document = read_yaml(WORKFLOWS / "inno-setup-release.yml")
        step = next(s for s in script_steps(document) if s.get("id") == "vt_config")
        with patch.dict(os.environ, VT_API_KEY="", REQUIRE_VIRUSTOTAL="true"):
            with self.assertRaisesRegex(ValueError, "VT_API_KEY is missing"):
                exec(compile(step["run"], "vt_config", "exec"), {})

    def test_optional_key_and_configured_key(self):
        document = read_yaml(WORKFLOWS / "inno-setup-release.yml")
        step = next(s for s in script_steps(document) if s.get("id") == "vt_config")
        for key, expected in (("", "false"), ("test-key", "true")):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "output"
                summary = Path(directory) / "summary"
                with patch.dict(os.environ, VT_API_KEY=key, REQUIRE_VIRUSTOTAL="false",
                                GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary)):
                    exec(compile(step["run"], "vt_config", "exec"), {})
                self.assertEqual(output.read_text(encoding="utf-8").strip(), f"enabled={expected}")
                if not key:
                    self.assertIn("no reports generated", summary.read_text(encoding="utf-8"))
