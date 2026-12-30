"""Read-only public repository secret audit; never publish raw Gitleaks findings."""

import argparse
import concurrent.futures
import functools
import json
import html
import hashlib
import hmac
import shutil
import os
import re
import subprocess
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path


NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}\Z")
FINDINGS_EXIT = 23
# Ephemeral key: only used to correlate identical candidate values during this process.
GROUP_KEY = os.urandom(32)


def valid_name(value):
    return isinstance(value, str) and NAME.fullmatch(value) and value not in (".", "..")


def discover(owner, token):
    if not OWNER.fullmatch(owner):
        raise ValueError("Invalid repository owner.")
    headers = {"Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "ElektroStudios-Secret-Audit"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    repositories = {}
    page = 1
    while True:
        query = urllib.parse.urlencode({"type": "owner", "per_page": 100, "page": page,
                                       "sort": "full_name", "direction": "asc"})
        request = urllib.request.Request(
            f"https://api.github.com/users/{owner}/repos?{query}", headers=headers)
        with urllib.request.urlopen(request, timeout=30) as response:
            entries = json.load(response)
        if not isinstance(entries, list):
            raise ValueError("Unexpected repository API response.")
        for entry in entries:
            if entry["owner"]["login"].casefold() != owner.casefold() or entry["private"] is not False:
                continue
            name = entry["name"]
            if not valid_name(name):
                raise ValueError("Unexpected repository name.")
            repositories[name.casefold()] = {
                "name": name, "archived": entry["archived"], "fork": entry["fork"]}
        if len(entries) < 100:
            break
        page += 1
    return sorted(repositories.values(), key=lambda entry: entry["name"].casefold())


def select(repositories, requested, include_archived, include_forks):
    if requested and not valid_name(requested):
        raise ValueError("Specify a repository name, not a URL or owner/name.")
    if requested:
        selected = [entry for entry in repositories
                    if entry["name"].casefold() == requested.casefold()]
        if not selected:
            raise ValueError("Requested repository was not found among owned public repositories.")
        return selected
    selected = [entry for entry in repositories
                if (include_archived or not entry["archived"])
                and (include_forks or not entry["fork"])]
    if not selected:
        raise ValueError("No owned public repositories match the selected filters.")
    return selected


def child_environment():
    # Do not let cloned content or the scanner inherit API or report credentials.
    environment = {key: value for key, value in os.environ.items()
                   if key not in ("GH_TOKEN", "GITHUB_TOKEN", "REPORT_PASSWORD",
                                  "GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML")
                   and not key.startswith("GIT_CONFIG_")}
    environment.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
                       GIT_CONFIG_GLOBAL=os.devnull, GIT_LFS_SKIP_SMUDGE="1")
    return environment


def run_quiet(arguments, directory, timeout):
    return subprocess.run(arguments, cwd=directory, env=child_environment(),
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=False).returncode


def scopes_for(mode):
    return ("current", "history") if mode == "both" else (mode,)


def status(name, count=None, error=None):
    value = {"status": name, "findings": count}
    if error:
        value["error"] = error
    return value


def new_result(owner, entry, mode):
    return {"repository": f"{owner}/{entry['name']}", "archived": entry["archived"],
            "fork": entry["fork"], "scans": {scope: status("pending") for scope in scopes_for(mode)}}


def clone_repository(url, destination, shallow):
    args = ["git", "-c", "core.hooksPath=/dev/null", "clone", "--bare", "--quiet"]
    args.extend(["--depth=1", "--single-branch", "--no-tags"] if shallow else ["--no-single-branch"])
    args.extend(["--", url, str(destination)])
    code = run_quiet(args, destination.parent, 600)
    if code != 0:
        return status("error", error="clone-failed")
    refs = run_quiet(["git", "-C", str(destination), "show-ref", "--quiet"], destination.parent, 30)
    if refs == 1:
        return status("empty", 0)
    if refs != 0:
        return status("error", error="ref-check-failed")
    return None


def source_reader(clone):
    """Read immutable Git blobs without checking out or executing repository code."""
    @functools.lru_cache(maxsize=8)
    def read(commit, file):
        if not re.fullmatch(r"[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", commit):
            return None
        if not file or "\0" in file or len(file) > 4096:
            return None
        object_name = f"{commit}:{file}"
        command = ["git", "-C", str(clone), "cat-file"]
        options = dict(env=child_environment(), stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, check=False)
        try:
            size = subprocess.run(command + ["-s", object_name], **options)
            if size.returncode or not 0 <= int(size.stdout) <= 8 * 1024 * 1024:
                return None
            blob = subprocess.run(command + ["blob", object_name], **options)
            if blob.returncode:
                return None
            content = blob.stdout.decode("utf-8-sig", errors="replace")
            data = None
            if file.lower().endswith(".json"):
                try:
                    data = json.loads(content)
                except (ValueError, RecursionError):
                    pass
            return content.splitlines(), data
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return None
    return read


def json_pair(line):
    """Parse an individual JSON property."""
    try:
        value = json.loads("{" + line.strip().removesuffix(",") + "}")
        if isinstance(value, dict) and len(value) == 1:
            return next(iter(value.items()))
    except (ValueError, RecursionError):
        pass
    return None


def verified_non_secret(repository, rule, file, secret, first_line, last_line, source):
    """Explain non-secret source contexts; never exempt an entire file or rule."""
    repo = repository.casefold()
    if (repo == "elektrostudios/ps3-quick-disc-decryptor"
            and rule == "generic-api-key"
            and file in ("Source/PS3QuickDiscDecryptor.Tests/DecryptionFileTests.vb",
                         "Source/PS3QuickDiscDecryptor.Tests/DecryptorProcessTests.vb")
            and secret.casefold() == "0123456789abcdef" + "abcdef0123456789"):
        return "Previously reviewed synthetic hexadecimal test constant."
    if source is None:
        return None
    lines, data = source
    if not 1 <= first_line <= last_line <= len(lines) or last_line - first_line > 100:
        return None
    selected = lines[first_line - 1:last_line]
    snippet = "\n".join(selected)
    if secret.replace("\r\n", "\n") not in snippet:
        return None
    if rule == "curl-auth-header" and secret in ("YOUR_SECRET_KEY", "YOUR_API_TOKEN"):
        if re.search(r"Authorization:\s*Bearer\s+" + re.escape(secret) + r"(?=[\"'\s]|$)", snippet):
            return "Literal documentation placeholder in a cURL authorization example."
    if (rule == "private-key" and repo == "elektrostudios/autoskills"
            and file == "packages/autoskills/skills-registry/dart-best-practices/SKILL.md"
            and re.fullmatch(r"-----BEGIN RSA PRIVATE KEY-----\\n'\s*\+\s*base64Encode\(fullBytes\)\s*\+\s*'\\n-----END RSA PRIVATE KEY-----", secret)):
        return "PEM formatting example containing a variable expression, not private key material."
    if rule != "generic-api-key":
        return None

    if (repo == "elektrostudios/autoskills"
            and file == "packages/autoskills/skills-registry/index.json"
            and isinstance(data, dict) and isinstance(data.get("skills"), dict)
            and re.fullmatch(r"[a-fA-F0-9]{64}", secret)):
        # Establish that the exact source property belongs to the explicit
        # sha256 map. A hash-shaped value anywhere else remains unverified.
        for offset, line in enumerate(selected):
            pair = json_pair(line)
            if pair is None or pair[1] != secret:
                continue
            key = pair[0]
            indentation = len(line) - len(line.lstrip())
            if not indentation:
                continue
            previous = next((candidate for candidate in reversed(lines[:first_line - 1 + offset])
                             if candidate.strip() and len(candidate) - len(candidate.lstrip()) < indentation), "")
            if not re.fullmatch(r'\s*"sha256"\s*:\s*\{\s*', previous):
                continue
            if any(isinstance(skill, dict) and isinstance(skill.get("sha256"), dict)
                   and skill["sha256"].get(key) == secret for skill in data["skills"].values()):
                return "File integrity checksum in the registry's explicit SHA-256 metadata map."

    if (repo == "elektrostudios/devcase-vb.net-code-analysis"
            and file.startswith("Source/tests/DevCase.CodeAnalysis.Tests/Rules/")
            and re.fullmatch(r"DCA[0-9]{3}\.[A-Za-z][A-Za-z0-9_]*", secret)
            and re.search(r'\bequivalenceKey\s*:=\s*"' + re.escape(secret) + '"', snippet)):
        return "Roslyn code-fix equivalence identifier, not an authentication key."
    if (repo == "elektrostudios/.net-assembly-info-shell-extension-for-windows"
            and file.endswith("/Fixtures/FixtureAssemblyBuilder.vb")
            and secret.casefold() in ("b77a5c561934e089", "b03f5f7f11d50a3a", "cc7b13ffcd2ddd51")
            and re.search(r'\btoken\s*=\s*"' + re.escape(secret) + '"', snippet, re.IGNORECASE)):
        return "Known public .NET assembly strong-name token."
    if (repo == "elektrostudios/torrent-tracker-registration-monitor"
            and file.endswith("/Helpers/UIHelpers.vb")
            and re.fullmatch(r"Keys\.(?:NumPad[0-9]|[A-Z]|D[0-9])", secret)
            and re.search(r"\bkeyData\s*[<>]=\s*" + re.escape(secret) + r"\b", snippet)):
        return "Windows Forms keyboard enum member used in a comparison."
    if (repo == "elektrostudios/walkingbreak-plugin-for-demonbuddy-diablo-iii-bot"
            and file.endswith("Config.xaml") and secret == "VerticalAlignment"
            and 'Content="Key:" VerticalAlignment="Center"' in snippet):
        return "XAML property name in a keyboard configuration label."
    if (repo == "elektrostudios/wallpin-set-desktop-wallpaper"
            and file.endswith("/skills/wallpin/references/lessons-and-regressions.md")
            and secret in ("37ac27e30b609a13ae7d642ebb2271f257329ed6",
                           "bdeaff48a7f8282f044c53bfde6513b82fb6dde5",
                           "31d165f0f78818991efdfaee365e3f49705dc8a0",
                           "003dca1e88a546e34a215a19f403420b0f5208fa")
            and f"\x60{secret}\x60" in snippet):
        return "Reviewed public Git commit identifier in development notes."
    if (repo == "elektrostudios/reusable-workflows" and file == "tests/test_secret_scan.py"
            and secret in ("0123456789abcdef", "abcdef0123456789")
            and 'finding = {"Secret": "0123456789abcdef" + "abcdef0123456789"' in snippet):
        return "Synthetic regression-test value for the secret scanner itself."

    if repo == "elektrostudios/picocrypt-ng":
        if (file.endswith("/testdata/normal/manifest.json") and isinstance(data, dict)
                and data.get("test_only") is True
                and data.get("notice") == "TEST ONLY PCV3 CONFORMANCE DATA; NOT SECRET OR OPERATIONAL"
                and isinstance(data.get("fixtures"), list) and re.fullmatch(r"[a-fA-F0-9]{64}", secret)):
            for line in selected:
                pair = json_pair(line)
                if pair and pair[1] == secret and re.fullmatch(r"[a-z0-9_]+_hex", pair[0]):
                    return "Explicitly documented non-operational cryptographic conformance-test vector."
        if (file.endswith(("/pcv3credential/keys.go", "/pcv3credential/outer.go"))
                and re.search(r'\b(?:KeyLabel|D1OuterCredentialLabel)\s*=\s*"' + re.escape(secret) + '"', snippet)
                and "Public protocol label" in snippet):
            return "Typed public cryptographic protocol label, documented as non-secret."
        if (file.endswith("/pcv3credential/owner_test.go")
                and re.search(r'\bconst ownerSecretSentinel\s*=\s*"' + re.escape(secret) + '"', snippet)
                and "Synthetic disclosure-test sentinel" in snippet):
            return "Explicit synthetic disclosure-test sentinel."
        if (file.endswith("/pcv3_production_wasm_test.go") and re.fullmatch(r"[a-fA-F0-9]{64}", secret)
                and re.search(r'frozenBrowserFile\(t,\s*"password\.bin",\s*"' + re.escape(secret) + r'"\)', snippet)):
            return "SHA-256 checksum argument for a frozen test-fixture file."
        if (file.endswith("/crypto_test.go") and re.fullmatch(r"[a-fA-F0-9]{128}", secret)
                and re.search(r'\bconst wantKeystream\s*=\s*"' + re.escape(secret) + '"', snippet)):
            return "Expected keystream in a deterministic cryptographic unit test."
        if (file.endswith("/keyfile/processor_test.go") and re.fullmatch(r"[a-fA-F0-9]{64}", secret)
                and re.search(r'\bconst wantKey\s*=\s*"' + re.escape(secret) + '"', snippet)):
            return "Expected cryptographic result in a deterministic unit test."
    return None


def sanitized_finding(repository, scope, finding, source=None):
    # Raw candidates are used locally for grouping and review only.
    if not isinstance(finding, dict):
        raise ValueError("Unexpected finding.")
    secret = finding.get("Secret")
    rule = str(finding["RuleID"])
    file = str(finding["File"])
    first_line, last_line = int(finding["StartLine"]), int(finding["EndLine"])
    commit = str(finding["Commit"])
    available = isinstance(secret, str) and bool(secret) and secret != "REDACTED"
    reason = verified_non_secret(repository, rule, file, secret, first_line, last_line, source) if available else None
    generic = rule.casefold().startswith("generic")
    test_path = bool(re.search(r"(?:^|[/._-])(?:tests?|fixtures?|examples?|samples?|docs?)(?:[/._-]|$)",
                               file, re.IGNORECASE))
    group_input = ("value\0" + secret if available else
                   "occurrence\0" + json.dumps([repository, scope, file, first_line, last_line, rule, commit,
                                               finding.get("StartColumn"), finding.get("EndColumn"),
                                               finding.get("Fingerprint")]))
    return {"repository": repository, "scope": scope, "file": file,
            "startLine": first_line, "endLine": last_line, "rule": rule, "commit": commit,
            "priority": ("reviewed-fixture" if reason else "generic" if generic else "specific-pattern"),
            "context": (reason if reason else "Scanner omitted the candidate value; manual review required" if not available else
                        "Test/example/documentation path; not proof of a false positive" if test_path else
                        "Unverified candidate"),
            "_group": hmac.new(GROUP_KEY, group_input.encode("utf-8"), hashlib.sha256).hexdigest()}


def group_findings(details):
    """Group identical candidate values across repositories, commits and scopes."""
    groups = {}
    for item in details:
        key = item["_group"]
        groups.setdefault(key, []).append({k: v for k, v in item.items() if k != "_group"})
    result = []
    for occurrences in groups.values():
        occurrences.sort(key=lambda item: (item["scope"] != "current", item["repository"].casefold(),
                                           item["file"], item["startLine"], item["commit"]))
        priorities = {item["priority"] for item in occurrences}
        priority = ("specific-pattern" if "specific-pattern" in priorities else
                    "generic" if "generic" in priorities else "reviewed-fixture")
        result.append({"priority": priority, "current": any(item["scope"] == "current" for item in occurrences),
                       "occurrences": occurrences})
    rank = {"specific-pattern": 0, "generic": 1, "reviewed-fixture": 2}
    result.sort(key=lambda group: (rank[group["priority"]], not group["current"],
                                   group["occurrences"][0]["repository"].casefold(),
                                   group["occurrences"][0]["file"], group["occurrences"][0]["startLine"]))
    for index, group in enumerate(result, 1):
        group["id"] = index
    return result


def scan_clone(repository, scope, clone, root, scanner):
    report = root / f"raw-{scope}.json"
    try:
        config = root / "config.toml"
        config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
        ignore = root / ".gitleaksignore"
        ignore.touch()
        code = run_quiet([scanner, "git", "--no-banner", "--no-color", "--redact=0",
                          "--exit-code", str(FINDINGS_EXIT), "--report-format", "json",
                          "--report-path", str(report), "--config", str(config),
                          "--gitleaks-ignore-path", str(ignore), "--ignore-gitleaks-allow",
                          "--log-opts=--all", "--timeout=600", str(clone)], root, 660)
        if code not in (0, FINDINGS_EXIT):
            return status("error", error="scanner-failed"), []
        if not report.is_file():
            if code == 0:
                return status("clean", 0), []
            return status("error", error="missing-report"), []
        findings = json.loads(report.read_text(encoding="utf-8"))
        if not isinstance(findings, list) or (code == FINDINGS_EXIT) != bool(findings):
            return status("error", error="inconsistent-report"), []
        read_source = source_reader(clone)
        details = [sanitized_finding(repository, scope, finding,
                                     read_source(str(finding.get("Commit", "")), str(finding.get("File", ""))))
                   for finding in findings]
        read_source.cache_clear()
        return status("findings" if details else "clean", len(details)), details
    except subprocess.TimeoutExpired:
        return status("error", error="scanner-timeout"), []
    except (OSError, ValueError, KeyError, TypeError):
        return status("error", error="scanner-report-error"), []
    finally:
        # Raw scanner output is never logged or uploaded and is removed immediately.
        report.unlink(missing_ok=True)


def scan_repository(owner, entry, mode, scanner):
    result = new_result(owner, entry, mode)
    details = []
    url = f"https://github.com/{owner}/{entry['name']}.git"
    try:
        # Never execute or check out untrusted repository code. In both mode, use
        # a local shallow clone of the same fetched history for the HEAD snapshot.
        with tempfile.TemporaryDirectory(prefix="secret-audit-") as directory:
            root = Path(directory)
            clone = root / "repository.git"
            initial = clone_repository(url, clone, mode == "current")
            if initial is not None:
                for scope in result["scans"]:
                    result["scans"][scope] = initial.copy()
                return result, details
            for scope in result["scans"]:
                try:
                    target = clone
                    if mode == "both" and scope == "current":
                        target = root / "snapshot.git"
                        initial = clone_repository(clone.as_uri(), target, True)
                        if initial is not None:
                            result["scans"][scope] = (status("error", error="default-branch-unavailable")
                                                       if initial["status"] == "empty" else initial)
                            continue
                    outcome, findings = scan_clone(result["repository"], scope, target, root, scanner)
                    result["scans"][scope] = outcome
                    details.extend(findings)
                except subprocess.TimeoutExpired:
                    result["scans"][scope] = status("error", error="snapshot-clone-timeout")
                except OSError:
                    result["scans"][scope] = status("error", error="snapshot-clone-error")
    except (OSError, subprocess.TimeoutExpired):
        for scope in result["scans"]:
            if result["scans"][scope]["status"] == "pending":
                result["scans"][scope] = status("error", error="clone-error-or-timeout")
    return result, details


def write_report(output, mode, results, groups=None):
    results = sorted(results, key=lambda item: item["repository"].casefold())
    counts = {}
    totals = {}
    for scope in scopes_for(mode):
        scans = [item["scans"][scope] for item in results]
        counts[scope] = {state: sum(scan["status"] == state for scan in scans)
                         for state in ("clean", "findings", "empty", "error", "pending")}
        totals[scope] = sum(scan["findings"] or 0 for scan in scans)
    document = {"schemaVersion": 2, "mode": mode, "repositories": len(results),
                "counts": counts, "findings": totals, "results": results}
    if groups is not None:
        document["distinctCandidates"] = {priority: sum(group["priority"] == priority for group in groups)
                                          for priority in ("specific-pattern", "generic", "reviewed-fixture")}
    output.mkdir(parents=True, exist_ok=True)
    temporary = output / "SUMMARY.tmp"
    temporary.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    temporary.replace(output / "SUMMARY.json")
    lines = ["# Gitleaks repository audit", "", f"Repositories selected: **{len(results)}**", "",
             "| Scope | Repositories with findings | Findings | Scan errors | Pending |",
             "| --- | ---: | ---: | ---: | ---: |"]
    for scope in scopes_for(mode):
        count = counts[scope]
        lines.append(f"| {scope} | {count['findings']} | {totals[scope]} | {count['error']} | {count['pending']} |")
    if groups is not None:
        categories = document["distinctCandidates"]
        lines.extend(["", "## Distinct candidates (duplicates grouped)", "",
                      f"- Specific credential patterns, review first: **{categories['specific-pattern']}**",
                      f"- Generic heuristic matches, uncertain: **{categories['generic']}**",
                      f"- Known non-secret matches: **{categories['reviewed-fixture']}**",
                      "", "These categories are not confirmation that a credential is valid or active."])
    lines.extend(["", "## What to do next", "",
                  "Download the **secret-audit** artifact, extract the outer ZIP, then open "
                  "**FINDINGS.7z** with 7-Zip using your report password. Open FINDINGS.html "
                  "for grouped candidates, starting with specific credential patterns. Expand a group to see every file, line and commit.",
                  "", "Counts below are raw occurrences, not distinct credentials. The encrypted report groups identical values. Findings are not confirmed active credentials. "
                  "Current and history counts can overlap; do not add them or subtract one from the other.",
                  "A successful run means the scan and encrypted report completed, not that no findings exist.",
                  "", "## Repository results", "",
                  "| Repository | Type | " + " | ".join(scope.title() for scope in scopes_for(mode)) + " |",
                  "| --- | --- | " + " | ".join("---:" for _ in scopes_for(mode)) + " |"])
    def cell(scan):
        if scan["status"] in ("clean", "findings"):
            return str(scan["findings"])
        return scan["status"] + (f" ({scan['error']})" if scan.get("error") else "")
    # Show actionable repositories first, then clean ones.
    ordered = sorted(results, key=lambda item: (
        not any(scan["status"] in ("findings", "error", "pending") for scan in item["scans"].values()),
        -sum(scan["findings"] or 0 for scan in item["scans"].values()), item["repository"].casefold()))
    for item in ordered:
        kind = ", ".join(label for key, label in (("fork", "Fork"), ("archived", "Archived")) if item[key]) or "Own"
        lines.append(f"| {item['repository']} | {kind} | " +
                     " | ".join(cell(item["scans"][scope]) for scope in scopes_for(mode)) + " |")
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    temporary.replace(output / "SUMMARY.md")
    return document


def validate_password(password):
    if not isinstance(password, str) or not password:
        raise ValueError("The GITLEAKS_REPORT_PASSWORD repository secret is missing or empty.")


def encrypt_report(output, document, details, password, archiver):
    validate_password(password)
    # Plaintext remains inside a private temporary directory, never in the artifact directory.
    groups = group_findings(details)
    ordered = [item for group in groups for item in group["occurrences"]]
    fields = ("repository", "scope", "file", "startLine", "endLine", "rule", "commit", "context")
    output = output.resolve()
    target = output / "FINDINGS.7z"
    staging = output / "FINDINGS.tmp.7z"
    try:
        with tempfile.TemporaryDirectory(prefix="secret-audit-private-") as directory:
            root = Path(directory)
            (root / "FINDINGS.json").write_text(json.dumps(
                {"summary": document, "groups": groups, "findings": ordered}, indent=2) + "\n", encoding="utf-8")
            headings = "".join(f"<th>{name}</th>" for name in
                               ("Repository", "Scope", "File", "Start line", "End line", "Rule", "Commit", "Context"))
            sections = []
            categories = (("specific-pattern", "Review first: specific credential patterns"),
                          ("generic", "Review if relevant: generic heuristics (often false positives)"),
                          ("reviewed-fixture", "Known non-secret matches"))
            for priority, title in categories:
                selected = [group for group in groups if group["priority"] == priority]
                sections.append(f"<h2>{title} ({len(selected)} distinct candidates)</h2>")
                if not selected:
                    sections.append("<p>None.</p>")
                for group in selected:
                    occurrences = group["occurrences"]
                    first = occurrences[0]
                    location = html.escape(f"{first['repository']} / {first['file']}:{first['startLine']}")
                    rules = html.escape(", ".join(sorted({item["rule"] for item in occurrences})))
                    scope = "Current code present" if group["current"] else "History only in scanned scopes"
                    rows = ["<tr>" + "".join(f"<td>{html.escape(str(item[field]))}</td>" for field in fields)
                            + "</tr>" for item in occurrences]
                    sections.append(f"<details><summary>#{group['id']} | {scope} | {rules} | "
                                    f"{len(occurrences)} occurrences | {location}</summary>"
                                    f"<table><thead><tr>{headings}</tr></thead><tbody>"
                                    + "".join(rows) + "</tbody></table></details>")
            page = ("<!doctype html><html lang='en'><meta charset='utf-8'>"
                    "<meta name='viewport' content='width=device-width, initial-scale=1'>"
                    "<title>Gitleaks findings</title><style>body{font:15px system-ui;margin:24px;color:#172033}"
                    "table{border-collapse:collapse;width:100%;margin:12px 0}td,th{border:1px solid #ccd2db;padding:8px;"
                    "text-align:left;overflow-wrap:anywhere}th{background:#e8edf5}"
                    "tr:nth-child(even){background:#f4f6fa}details{border:1px solid #ccd2db;padding:12px;margin:6px 0}"
                    "summary{cursor:pointer;overflow-wrap:anywhere}"
                    "</style><h1>Gitleaks findings</h1>"
                    f"<p><strong>{len(groups)} distinct candidates</strong> across {len(ordered)} raw occurrences. "
                    "Identical values are grouped even across commits and repositories. Review each group once.</p>"
                    "<p>Specific patterns are a higher review priority, not verified active credentials. "
                    "Generic matches are uncertain, not automatically safe. Only explicitly reviewed fixtures are marked harmless. "
                    "No candidate values or grouping digests are retained in the report. "
                    "Rotate confirmed exposed credentials. Expand any group for all locations.</p>"
                    + "".join(sections) + "</html>")
            (root / "FINDINGS.html").write_text(page, encoding="utf-8")
            staging.unlink(missing_ok=True)
            # Do not print the password, command, filenames or scanner output.
            code = run_quiet([archiver, "a", "-t7z", "-mhe=on", f"-p{password}", "-y",
                              str(staging), "FINDINGS.html", "FINDINGS.json"], root, 120)
            if code != 0 or not staging.is_file():
                raise RuntimeError("Encrypted report creation failed.")
            if run_quiet([archiver, "t", f"-p{password}", str(staging)], root, 120) != 0:
                raise RuntimeError("Encrypted report verification failed.")
            wrong_password = "INVALID-REPORT-PASSWORD" if password != "INVALID-REPORT-PASSWORD" else "OTHER-INVALID-PASSWORD"
            if run_quiet([archiver, "t", f"-p{wrong_password}", str(staging)], root, 120) == 0:
                raise RuntimeError("Report unexpectedly opened with an invalid password.")
            staging.replace(target)
    finally:
        staging.unlink(missing_ok=True)


def boolean(value):
    if value not in ("true", "false"):
        raise argparse.ArgumentTypeError("Expected true or false.")
    return value == "true"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repository", default="")
    parser.add_argument("--mode", choices=("both", "history", "current"), default="both")
    parser.add_argument("--include-archived", type=boolean, default=True)
    parser.add_argument("--include-forks", type=boolean, default=True)
    parser.add_argument("--scanner", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    # Remove the report password from the environment before launching child processes.
    password = os.environ.pop("REPORT_PASSWORD", "")
    try:
        validate_password(password)
        archiver = shutil.which("7z") or shutil.which("7zz")
        if not archiver:
            raise ValueError("7-Zip CLI is not installed.")
        scanner = str(Path(args.scanner).resolve(strict=True))
        entries = select(discover(args.owner, os.environ.get("GH_TOKEN")), args.repository,
                         args.include_archived, args.include_forks)
    except ValueError as exc:
        print(f"Audit setup failed: {exc}", flush=True)
        return 2
    except OSError:
        print("Audit setup failed: repository discovery or scanner access failed.", flush=True)
        return 2
    results = {entry["name"]: new_result(args.owner, entry, args.mode) for entry in entries}
    details = []
    write_report(args.output, args.mode, results.values())
    print(f"Selected {len(entries)} public repositories. Mode: {args.mode}.", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        futures = {executor.submit(scan_repository, args.owner, entry, args.mode, scanner):
                   entry["name"] for entry in entries}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            results[name], findings = future.result()
            details.extend(findings)
            write_report(args.output, args.mode, results.values())
            counts = ", ".join(f"{scope}: {scan['status']} ({scan['findings'] if scan['findings'] is not None else '-'})"
                               for scope, scan in results[name]["scans"].items())
            print(f"Completed: {name} | {counts}", flush=True)
    groups = group_findings(details)
    document = write_report(args.output, args.mode, results.values(), groups)
    try:
        encrypt_report(args.output, document, details, password, archiver)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
        print("Encrypted report creation or verification failed. No plaintext report was uploaded.", flush=True)
        return 2
    if any(count["error"] or count["pending"] for count in document["counts"].values()):
        print("Audit incomplete: one or more scans failed. See the report.", flush=True)
        return 2
    unresolved = sum(group["priority"] != "reviewed-fixture" for group in groups)
    if unresolved:
        print(f"::warning::{unresolved} distinct unverified candidates. Review specific patterns first in the encrypted report.", flush=True)
    elif groups:
        print("Only known non-secret matches were detected.", flush=True)
    else:
        print("No potential secrets detected in the selected scope.", flush=True)
    # Findings are audit results, not technical failures.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
