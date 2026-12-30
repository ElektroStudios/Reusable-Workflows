"""Regression tests for the centralized documentation link checker."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "link-checker.py"
SPEC = importlib.util.spec_from_file_location("link_checker", SCRIPT)
SCAN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCAN)


class LinkCheckerTests(unittest.TestCase):
    def test_select_keeps_forks_and_named_selection_overrides_filters(self):
        entries = [{"name": "Own", "archived": False, "fork": False},
                   {"name": "Fork", "archived": True, "fork": True}]
        self.assertEqual(len(SCAN.select(entries, "", True, True)), 2)
        self.assertEqual(SCAN.select(entries, "fork", False, False), entries[1:])
        self.assertEqual(SCAN.select(entries, "", False, False), entries[:1])

    def test_rendered_markdown_not_code_or_comments(self):
        source = """[Link](https://site.org/a_(b))
[Reference][ref]

[ref]: https://site.org/reference

https://site.org/bare
![Image](https://site.org/image.png)
<a href="https://site.org/html">HTML</a>
<!-- https://site.org/comment -->

| Example |
| --- |
| [Table link](https://site.org/table) |

`https://site.org/inline-code`

```text
https://site.org/fenced
```
"""
        urls = {url for url, _ in SCAN.extract_links(source)}
        self.assertEqual(urls, {"https://site.org/a_(b)", "https://site.org/reference",
                               "https://site.org/bare", "https://site.org/image.png", "https://site.org/html",
                               "https://site.org/table"})

    def test_url_policy(self):
        self.assertEqual(SCAN.normalize_url("https://SITE.org/page#section"), "https://site.org/page")
        self.assertEqual(SCAN.normalize_url("https://site.org/?page=2"), "https://site.org/?page=2")
        for value in ("https://example.com/a", "http://localhost/a", "https://user:pass@site.org/",
                      "https://site.org:8443/", "https://site.org/?access_token=abc", "file:///etc/passwd"):
            self.assertIsNone(SCAN.normalize_url(value), value)

    def test_nonpublic_dns_is_rejected(self):
        with patch.object(SCAN.socket, "getaddrinfo", return_value=[
                (2, 1, 6, "", ("127.0.0.1", 443)), (2, 1, 6, "", ("8.8.8.8", 443))]):
            with self.assertRaises(ValueError):
                SCAN.public_addresses("site.org", 443)

    def test_redirect_is_revalidated(self):
        calls = []
        def request(url):
            calls.append(url)
            return 302, "http://localhost/private"
        self.assertEqual(SCAN.follow("https://site.org/", request)[0], "skipped")
        self.assertEqual(len(calls), 1)

    def test_only_repeated_missing_responses_are_broken(self):
        for first, second, expected in [
            (("missing", "404"), ("missing", "410"), "broken"),
            (("missing", "404"), ("ok", "200"), "ok"),
            (("missing", "404"), ("unverified", "HTTP 403"), "unverified"),
            (("unverified", "HTTP 429"), ("missing", "404"), "unverified")]:
            with self.subTest(first=first, second=second):
                outcomes = iter((first, second))
                self.assertEqual(SCAN.check_url("https://site.org/", lambda _: next(outcomes), lambda _: None)[0], expected)

    def test_report_lists_all_repositories_but_only_repeated_missing_links(self):
        rows = [{"repository": f"Example/R{i}", "fork": False, "archived": False,
                 "documents": 1, "skippedDocuments": 0, "error": None, "commit": "a" * 40} for i in range(110)]
        links = {r["repository"]: set() for r in rows}
        links["Example/R0"] = {("https://site.org/gone?foo=bar", "<script>bad</script>.md", 1),
                               ("https://site.org/blocked", "README.md", 2)}
        outcomes = {"https://site.org/gone?foo=bar": ("broken", "HTTP 404 and 404 on two requests"),
                    "https://site.org/blocked": ("unverified", "HTTP 403")}
        report = SCAN.build_report(rows, links, outcomes)
        report["scope"] = "all-markdown"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            SCAN.render_report(output, report)
            restored = json.loads((output / "REPORT.json").read_text())
            self.assertEqual(len(restored["repositories"]), 110)
            self.assertEqual(len(restored["issues"]), 1)
            self.assertNotIn("foo=bar", json.dumps(restored))
            self.assertNotIn("site.org/blocked", json.dumps(restored))
            page = (output / "REPORT.html").read_text()
            self.assertNotIn("<script>bad</script>", page)
            self.assertIn('id="repoPager"', page)

    def test_scheduler_checks_multiple_hosts_and_reports_progress(self):
        urls = ["https://a.org/" + str(i) for i in range(10)] + ["https://b.org/1", "https://c.org/1"]
        messages = []
        calls = []
        def check(url):
            calls.append(url)
            return "ok", "200"
        results = SCAN.check_urls(urls, checker=check, workers=3, per_host=1, emit=messages.append)
        self.assertEqual(set(results), set(urls))
        self.assertIn("https://b.org/1", calls[:3])
        self.assertIn("https://c.org/1", calls[:3])
        self.assertIn("12/12 (100.0%)", messages[-1])
        self.assertIn("reachable: 12", messages[-1])

    def test_unstarted_urls_are_not_counted_as_checked(self):
        url = "https://site.org/1"
        results = {}
        rows = [{"repository": "Example/Repo", "fork": False, "archived": False,
                 "documents": 1, "skippedDocuments": 0, "error": None, "commit": "a" * 40}]
        report = SCAN.build_report(rows, {"Example/Repo": {(url, "README.md", 1)}}, results)
        self.assertEqual(report["uniqueUrlsChecked"], 0)
        self.assertEqual(report["uniqueUrlsNotChecked"], 1)
        self.assertEqual(SCAN.report_exit_code(report), 2)
        self.assertEqual(report["totals"]["notChecked"], 1)
        self.assertEqual(report["issues"], [])

    def test_elapsed_time_does_not_stop_scheduling(self):
        urls = ["https://site.org/" + str(i) for i in range(3)]
        messages = []
        calls = []
        def check(url):
            calls.append(url)
            return "ok", "200"
        clock = iter(range(0, 1000000, 7200))
        with patch.object(SCAN.time, "monotonic", side_effect=lambda: next(clock)):
            results = SCAN.check_urls(urls, checker=check, workers=1, per_host=1, emit=messages.append)
        self.assertEqual(set(calls), set(urls))
        self.assertEqual(len(results), 3)
        self.assertIn("3/3 (100.0%)", messages[-1])

    def test_suspended_host_is_not_counted_as_checked(self):
        urls = ["https://blocked.org/" + str(i) for i in range(1000)]
        messages = []
        calls = []
        def check(url):
            calls.append(url)
            SCAN.GATES["blocked.org"].observe(429)
            return "unverified", "HTTP 429"
        with patch.object(SCAN, "GATES", SCAN.defaultdict(SCAN.HostGate)):
            results = SCAN.check_urls(urls, checker=check, workers=1, per_host=1, emit=messages.append)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sum(r[0] == "deferred" for r in results.values()), 999)
        row = {"repository": "Example/Repo", "fork": False, "archived": False,
               "documents": 1, "skippedDocuments": 0, "error": None, "commit": "a" * 40}
        report = SCAN.build_report([row], {"Example/Repo": {(url, "README.md", 1) for url in urls}}, results)
        self.assertEqual(report["uniqueUrlsChecked"], 1)
        self.assertEqual(report["uniqueUrlsNotChecked"], 999)
        self.assertEqual(SCAN.report_exit_code(report), 0)
        row["error"] = "Repository clone failed"
        self.assertEqual(SCAN.report_exit_code(report), 2)
        row["error"] = None
        row["skippedDocuments"] = 1
        self.assertEqual(SCAN.report_exit_code(report), 2)
        self.assertEqual(report["totals"]["notChecked"], 999)
        self.assertEqual(report["totals"]["unverified"], 1)
        self.assertEqual(report["issues"], [])

    def test_repeated_forbidden_suspends_host_but_success_resets_counter(self):
        gate = SCAN.HostGate()
        for _ in range(4):
            gate.observe(403)
        self.assertFalse(gate.limited)
        gate.observe(200)
        for _ in range(4):
            gate.observe(403)
        self.assertFalse(gate.limited)
        gate.observe(403)
        self.assertTrue(gate.limited)

    def test_readme_collection_uses_partial_clone_and_root_tree_only(self):
        entry = {"name": "Repo", "fork": True, "archived": False}
        calls = []
        def fake_git(root, *args, **kwargs):
            calls.append(args)
            if args[0] == "clone":
                return b""
            if args[0] == "for-each-ref":
                return b"refs/heads/main"
            if args[0] == "rev-parse":
                return b"a" * 40
            if args[0] == "ls-tree":
                return b"100644 blob abcd\tREADME.md\0" + b"100644 blob efgh\tProgram.vb\0"
            if args[:2] == ("cat-file", "-s"):
                return b"30"
            if args[:2] == ("cat-file", "blob"):
                return b"[Link](https://site.org/)"
            raise AssertionError(args)
        with patch.object(SCAN, "git", side_effect=fake_git):
            row, links = SCAN.collect("Example", entry, "readme-only")
        self.assertIn("--filter=blob:none", calls[0])
        self.assertIn(("ls-tree", "-z", "HEAD"), calls)
        self.assertEqual(row["documents"], 1)
        self.assertEqual(links, {("https://site.org/", "README.md", 1)})
        self.assertNotIn(("cat-file", "blob", "efgh"), calls)

    def test_scope(self):
        self.assertTrue(SCAN.is_document("README.md", "readme-only"))
        self.assertFalse(SCAN.is_document("docs/README.md", "readme-only"))
        self.assertTrue(SCAN.is_document("docs/README.md", "all-markdown"))
        self.assertFalse(SCAN.is_document("docs/index.html", "all-markdown"))
        for path in ("Source/Form.vb", "Source/Program.cs", "data.json", "README.xml", "script.py", "docs/index.html"):
            for scope in ("all-markdown", "readme-only"):
                self.assertFalse(SCAN.is_document(path, scope), (path, scope))
