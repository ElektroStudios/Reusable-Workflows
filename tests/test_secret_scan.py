"""Regression tests for the centralized secret audit."""

import importlib.util
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "secret-scan.py"
SPEC = importlib.util.spec_from_file_location("secret_scan", SCRIPT)
SCAN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCAN)


class SecretScanTests(unittest.TestCase):
    def test_discovery_paginates_and_excludes_private_and_other_owners(self):
        def entry(name, owner="Example", private=False, archived=False, fork=False):
            return {"name": name, "owner": {"login": owner}, "private": private,
                    "archived": archived, "fork": fork}

        page_one = [entry(f"Repo-{index}") for index in range(100)]
        page_two = [entry("Archived", archived=True), entry("Fork", fork=True),
                    entry("Private", private=True), entry("Other", owner="Someone")]
        responses = [io.BytesIO(json.dumps(page).encode()) for page in (page_one, page_two)]
        with patch("urllib.request.urlopen", side_effect=responses) as fetch:
            repositories = SCAN.discover("Example", None)
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(len(repositories), 102)
        self.assertEqual(len(SCAN.select(repositories, "", True, False)), 101)
        self.assertEqual(len(SCAN.select(repositories, "", False, False)), 100)
        self.assertEqual(SCAN.select(repositories, "archived", True, False)[0]["name"], "Archived")

    def test_invalid_or_unavailable_repository_fails(self):
        for name in ("../secret", "Owner/Repo", "Private"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                SCAN.select([], name, True, True)

    def test_child_process_does_not_inherit_discovery_token(self):
        with patch.dict(os.environ, {"GH_TOKEN": "fixture", "GITHUB_TOKEN": "fixture",
                                     "GITLEAKS_CONFIG": "fixture"}):
            environment = SCAN.child_environment()
        self.assertNotIn("GH_TOKEN", environment)
        self.assertNotIn("GITHUB_TOKEN", environment)
        self.assertNotIn("GITLEAKS_CONFIG", environment)
        self.assertEqual(environment["GIT_TERMINAL_PROMPT"], "0")

    def test_public_reports_distinguish_pending_error_and_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            results = [
                {"repository": "Example/A", "status": "clean", "findings": 0},
                {"repository": "Example/B", "status": "findings", "findings": 2},
                {"repository": "Example/C", "status": "error", "findings": None,
                 "error": "scanner-failed"},
                {"repository": "Example/D", "status": "pending", "findings": None},
            ]
            report = SCAN.write_report(output, "history", results)
            self.assertEqual(report["findings"], 2)
            self.assertEqual(report["counts"]["error"], 1)
            self.assertEqual(report["counts"]["pending"], 1)
            self.assertEqual(set(path.name for path in output.iterdir()),
                             {"SUMMARY.json", "SUMMARY.md"})

    def test_raw_findings_are_discarded(self):
        def fake_process(arguments, directory, timeout):
            if arguments[0] == "git":
                return 0
            report = Path(arguments[arguments.index("--report-path") + 1])
            report.write_text(json.dumps([{"Secret": "fixture-value",
                                           "File": "fixture-location"}]), encoding="utf-8")
            return SCAN.FINDINGS_EXIT

        with patch.object(SCAN, "run_quiet", side_effect=fake_process):
            result = SCAN.scan_repository("Example", {"name": "Repo", "archived": False,
                                                       "fork": False}, "history", "/fake/scanner")
        self.assertEqual(result["status"], "findings")
        self.assertEqual(result["findings"], 1)
        self.assertNotIn("fixture", json.dumps(result))

    def test_scanner_errors_are_not_reported_as_clean(self):
        with patch.object(SCAN, "run_quiet", side_effect=[0, 0, 2]):
            result = SCAN.scan_repository("Example", {"name": "Repo", "archived": False,
                                                       "fork": False}, "history", "/fake/scanner")
        self.assertEqual(result["status"], "error")
        self.assertIsNone(result["findings"])

    @unittest.skipUnless(os.environ.get("TEST_GITLEAKS"), "Real CLI integration test is opt-in.")
    def test_real_scanner_detects_history_but_not_clean_current_snapshot(self):
        scanner = os.environ["TEST_GITLEAKS"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            env = SCAN.child_environment()

            def git(*args):
                subprocess.run(["git", "-C", str(source), *args], env=env,
                               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            git("init", "-b", "main")
            git("config", "user.name", "Fixture")
            git("config", "user.email", "fixture@example.invalid")
            # Deliberately synthetic generic secret; never use a real credential in fixtures.
            (source / "config.txt").write_text(
                'api_key = "' + "aZ9v" + "B2rQ7sX4mN8cT1kP6wE3jH5u" + '"\n', encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "Fixture")
            (source / "config.txt").write_text("mode = demo\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "Clean snapshot")

            original = SCAN.run_quiet

            def local_clone(arguments, working_directory, timeout):
                arguments = list(arguments)
                for index, value in enumerate(arguments):
                    if value == "https://github.com/Example/Repo.git":
                        arguments[index] = source.as_uri()
                return original(arguments, working_directory, timeout)

            entry = {"name": "Repo", "archived": False, "fork": False}
            with patch.object(SCAN, "run_quiet", side_effect=local_clone):
                history = SCAN.scan_repository("Example", entry, "history", scanner)
                current = SCAN.scan_repository("Example", entry, "current", scanner)
            self.assertEqual(history["status"], "findings", history)
            self.assertGreater(history["findings"], 0)
            self.assertEqual(current["status"], "clean", current)


if __name__ == "__main__":
    unittest.main()
