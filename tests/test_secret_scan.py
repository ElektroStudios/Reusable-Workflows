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

ENTRY = {"name": "Repo", "archived": False, "fork": False}
PASSWORD = "Synthetic-Report-Fixture-Password-Not-For-Production"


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
        self.assertEqual(len(SCAN.select(repositories, "", True, True)), 102)
        self.assertEqual(SCAN.select(repositories, "archived", False, False)[0]["name"], "Archived")
        self.assertEqual(SCAN.select(repositories, "fork", False, False)[0]["name"], "Fork")

    def test_invalid_or_unavailable_repository_fails(self):
        for name in ("../secret", "Owner/Repo", "Private"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                SCAN.select([], name, True, True)

    def test_child_process_does_not_inherit_discovery_or_report_credentials(self):
        with patch.dict(os.environ, {"GH_TOKEN": "fixture", "GITHUB_TOKEN": "fixture",
                                     "REPORT_PASSWORD": PASSWORD, "GITLEAKS_CONFIG": "fixture"}):
            environment = SCAN.child_environment()
        for key in ("GH_TOKEN", "GITHUB_TOKEN", "REPORT_PASSWORD", "GITLEAKS_CONFIG"):
            self.assertNotIn(key, environment)
        self.assertEqual(environment["GIT_TERMINAL_PROMPT"], "0")

    def test_public_summary_distinguishes_scopes_errors_and_pending(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            results = [SCAN.new_result("Example", dict(ENTRY, name=name), "both")
                       for name in ("A", "B", "C", "D")]
            results[0]["scans"]["current"] = SCAN.status("clean", 0)
            results[0]["scans"]["history"] = SCAN.status("findings", 4)
            results[1]["scans"]["current"] = SCAN.status("findings", 2)
            results[1]["scans"]["history"] = SCAN.status("findings", 3)
            results[2]["scans"]["current"] = SCAN.status("error", error="scanner-failed")
            report = SCAN.write_report(output, "both", results)
            self.assertEqual(report["findings"], {"current": 2, "history": 7})
            self.assertEqual(report["counts"]["current"]["error"], 1)
            self.assertEqual(report["counts"]["history"]["pending"], 2)
            self.assertEqual(set(path.name for path in output.iterdir()),
                             {"SUMMARY.json", "SUMMARY.md"})
            self.assertIn("FINDINGS.7z", (output / "SUMMARY.md").read_text())

    def test_raw_findings_are_discarded_and_only_location_fields_retained(self):
        def fake_process(arguments, directory, timeout):
            if arguments[0] == "git":
                return 0
            report = Path(arguments[arguments.index("--report-path") + 1])
            report.write_text(json.dumps([{"Secret": "fixture-secret-value",
                                           "Match": "fixture-matched-text",
                                           "Message": "fixture-commit-message",
                                           "File": "config.txt", "StartLine": 7,
                                           "EndLine": 7, "RuleID": "generic-api-key",
                                           "Commit": "a" * 40}]), encoding="utf-8")
            return SCAN.FINDINGS_EXIT

        with patch.object(SCAN, "run_quiet", side_effect=fake_process):
            result, details = SCAN.scan_repository("Example", ENTRY, "both", "/fake/scanner")
        self.assertEqual(result["scans"]["current"], SCAN.status("findings", 1))
        self.assertEqual(result["scans"]["history"], SCAN.status("findings", 1))
        self.assertEqual(len(details), 2)
        self.assertEqual(details[0]["file"], "config.txt")
        self.assertEqual(details[0]["startLine"], 7)
        self.assertNotIn("fixture", json.dumps(details))
        self.assertNotIn("config.txt", json.dumps(result))

    def test_grouping_distinguishes_values_and_prioritizes_specific_patterns(self):
        def finding(value, rule="generic-api-key", file="config.txt"):
            return {"Secret": value, "RuleID": rule, "File": file, "StartLine": 2,
                    "EndLine": 2, "Commit": "a" * 40}
        first = SCAN.sanitized_finding("Example/A", "current", finding("fixture-one"))
        repeated = SCAN.sanitized_finding("Example/B", "history", finding("fixture-one"))
        second = SCAN.sanitized_finding("Example/A", "history", finding("fixture-two", "github-pat"))
        groups = SCAN.group_findings([first, repeated, second])
        self.assertEqual(len(groups), 2)
        self.assertEqual(groups[0]["priority"], "specific-pattern")
        self.assertEqual(len(groups[1]["occurrences"]), 2)
        self.assertTrue(groups[1]["current"])
        self.assertNotIn(first["_group"], json.dumps(groups))
        self.assertNotIn("fixture-one", json.dumps(groups))

    def test_reviewed_fixture_is_exact_not_a_blanket_test_exclusion(self):
        finding = {"Secret": "0123456789abcdef" + "abcdef0123456789",
                   "RuleID": "generic-api-key",
                   "File": "Source/PS3QuickDiscDecryptor.Tests/DecryptionFileTests.vb",
                   "StartLine": 22, "EndLine": 22, "Commit": "a" * 40}
        repo = "ElektroStudios/PS3-Quick-Disc-Decryptor"
        known = SCAN.sanitized_finding(repo, "current", finding)
        changed = SCAN.sanitized_finding(repo, "current", dict(finding, Secret="different"))
        self.assertEqual(known["priority"], "reviewed-fixture")
        self.assertEqual(changed["priority"], "generic")
        self.assertEqual(SCAN.sanitized_finding("Example/Other", "history", finding)["priority"], "generic")
        self.assertEqual(SCAN.group_findings([known, SCAN.sanitized_finding("Example/Other", "history", finding)])[0]["priority"], "generic")

    def test_scanner_errors_are_not_reported_as_clean(self):
        with patch.object(SCAN, "run_quiet", side_effect=[0, 0, 2]):
            result, details = SCAN.scan_repository("Example", ENTRY, "history", "/fake/scanner")
        self.assertEqual(result["scans"]["history"]["status"], "error")
        self.assertIsNone(result["scans"]["history"]["findings"])
        self.assertEqual(details, [])

    def test_invalid_password_fails_without_writing_report(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for value in ("", None):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    SCAN.encrypt_report(output, {}, [], value, "/fake/archiver")
            self.assertEqual(list(output.iterdir()), [])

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
            (source / "config.txt").write_text(
                'api_key = "' + "aZ9v" + "B2rQ7sX4mN8cT1kP6wE3jH5u" + '"\n', encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "Fixture")
            (source / "config.txt").write_text("mode = demo\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "Clean snapshot")

            original = SCAN.run_quiet

            def local_clone(arguments, working_directory, timeout):
                arguments = [source.as_uri() if value == "https://github.com/Example/Repo.git"
                             else value for value in arguments]
                return original(arguments, working_directory, timeout)

            with patch.object(SCAN, "run_quiet", side_effect=local_clone):
                result, details = SCAN.scan_repository("Example", ENTRY, "both", scanner)
            self.assertEqual(result["scans"]["history"]["status"], "findings", result)
            self.assertGreater(result["scans"]["history"]["findings"], 0)
            self.assertEqual(result["scans"]["current"], SCAN.status("clean", 0))
            self.assertTrue(all(item["scope"] == "history" for item in details))
            self.assertTrue(all(item["file"] == "config.txt" for item in details))
            (source / "config.txt").write_text(
                'api_key = "' + "aZ9v" + "B2rQ7sX4mN8cT1kP6wE3jH5u" + '"\n', encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "Repeat synthetic fixture")
            with patch.object(SCAN, "run_quiet", side_effect=local_clone):
                result, details = SCAN.scan_repository("Example", ENTRY, "both", scanner)
            self.assertEqual(result["scans"]["current"]["status"], "findings", result)
            groups = SCAN.group_findings(details)
            self.assertEqual(len(groups), 1)
            self.assertTrue(groups[0]["current"])
            self.assertGreaterEqual(len(groups[0]["occurrences"]), 2)
            report = SCAN.write_report(root / "summary", "both", [result], groups)
            self.assertEqual(sum(report["distinctCandidates"].values()), 1)
            self.assertNotIn(details[0]["_group"], json.dumps(report))

    def test_password_validation_preserves_nonempty_passwords(self):
        for value in ("a", "short", " " * 3, "  password with spaces  ", "contraseña ñ 🔑", "a" * 256, "INVALID-REPORT-PASSWORD"):
            with self.subTest(value=value):
                SCAN.validate_password(value)

    @unittest.skipUnless(os.environ.get("TEST_GITLEAKS"), "Real CLI integration test is opt-in.")
    def test_real_archiver_accepts_custom_passwords(self):
        archiver = shutil.which("7z") or shutil.which("7zz")
        self.assertIsNotNone(archiver)
        for password in ("x", "  contraseña ñ 🔑  ", "INVALID-REPORT-PASSWORD"):
            with self.subTest(password=password), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                output = root / "artifact"
                document = SCAN.write_report(output, "both", [SCAN.new_result("Example", ENTRY, "both")])
                SCAN.encrypt_report(output, document, [], password, archiver)
                extracted = root / "extracted"
                self.assertEqual(SCAN.run_quiet([archiver, "x", f"-p{password}",
                                                f"-o{extracted}", "-y", str(output / "FINDINGS.7z")],
                                               root, 120), 0)
                self.assertTrue((extracted / "FINDINGS.html").is_file())

    @unittest.skipUnless(os.environ.get("TEST_GITLEAKS"), "Real CLI integration test is opt-in.")
    def test_encrypted_report_can_only_be_opened_with_password(self):
        archiver = shutil.which("7z") or shutil.which("7zz")
        self.assertIsNotNone(archiver)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "artifact"
            document = SCAN.write_report(output, "both", [SCAN.new_result("Example", ENTRY, "both")])
            details = [{"repository": "Example/Repo", "scope": "current",
                        "file": "<script>alert(1)</script>", "startLine": 42, "endLine": 43,
                        "rule": "generic-api-key", "commit": "a" * 40,
                        "priority": "generic", "context": "Unverified candidate", "_group": "test-internal-id"}]
            SCAN.encrypt_report(output, document, details, PASSWORD, archiver)
            archive = output / "FINDINGS.7z"
            self.assertEqual(set(path.name for path in output.iterdir()),
                             {"SUMMARY.json", "SUMMARY.md", "FINDINGS.7z"})
            self.assertNotIn(b"<script>alert(1)</script>", archive.read_bytes())
            self.assertNotIn("generic-api-key", (output / "SUMMARY.json").read_text())
            self.assertNotEqual(SCAN.run_quiet([archiver, "t", "-pWRONG", str(archive)], root, 120), 0)
            extracted = root / "extracted"
            self.assertEqual(SCAN.run_quiet([archiver, "x", f"-p{PASSWORD}",
                                            f"-o{extracted}", "-y", str(archive)], root, 120), 0)
            restored = json.loads((extracted / "FINDINGS.json").read_text())
            self.assertEqual(restored["findings"], [{k: v for k, v in details[0].items() if k != "_group"}])
            self.assertNotIn("test-internal-id", json.dumps(restored))
            page = (extracted / "FINDINGS.html").read_text()
            self.assertIn("&lt;script&gt;", page)
            self.assertNotIn("<script>", page)


if __name__ == "__main__":
    unittest.main()
