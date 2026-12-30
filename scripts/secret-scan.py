"""Read-only public repository secret audit; never publish raw Gitleaks findings."""

import argparse
import concurrent.futures
import json
import html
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


def sanitized_finding(repository, scope, finding):
    # Explicit allowlist: never retain the matched text, secret value or commit message.
    if not isinstance(finding, dict):
        raise ValueError("Unexpected finding.")
    return {"repository": repository, "scope": scope, "file": str(finding["File"]),
            "startLine": int(finding["StartLine"]), "endLine": int(finding["EndLine"]),
            "rule": str(finding["RuleID"]), "commit": str(finding["Commit"])}


def scan_clone(repository, scope, clone, root, scanner):
    try:
        report = root / f"raw-{scope}.json"
        config = root / "config.toml"
        config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
        ignore = root / ".gitleaksignore"
        ignore.touch()
        code = run_quiet([scanner, "git", "--no-banner", "--no-color", "--redact=100",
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
        details = [sanitized_finding(repository, scope, finding) for finding in findings]
        return status("findings" if details else "clean", len(details)), details
    except subprocess.TimeoutExpired:
        return status("error", error="scanner-timeout"), []
    except (OSError, ValueError, KeyError, TypeError):
        return status("error", error="scanner-report-error"), []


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


def write_report(output, mode, results):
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
    lines.extend(["", "## What to do next", "",
                  "Download the **secret-audit** artifact, extract the outer ZIP, then open "
                  "**FINDINGS.7z** with 7-Zip using your report password. Open FINDINGS.html "
                  "for every finding, including file, line, rule and commit. No reruns per repository are needed.",
                  "", "Findings are potential secrets, not confirmed active credentials. "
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
    ordered = sorted(details, key=lambda item: (item["scope"] != "current",
                     item["repository"].casefold(), item["file"], item["startLine"], item["commit"]))
    fields = ("repository", "scope", "file", "startLine", "endLine", "rule", "commit")
    output = output.resolve()
    target = output / "FINDINGS.7z"
    staging = output / "FINDINGS.tmp.7z"
    try:
        with tempfile.TemporaryDirectory(prefix="secret-audit-private-") as directory:
            root = Path(directory)
            (root / "FINDINGS.json").write_text(json.dumps(
                {"summary": document, "findings": ordered}, indent=2) + "\n", encoding="utf-8")
            rows = ["<tr>" + "".join(f"<td>{html.escape(str(item[field]))}</td>" for field in fields)
                    + "</tr>" for item in ordered]
            headings = "".join(f"<th>{name}</th>" for name in
                               ("Repository", "Scope", "File", "Start line", "End line", "Rule", "Commit"))
            page = ("<!doctype html><html lang='en'><meta charset='utf-8'>"
                    "<meta name='viewport' content='width=device-width, initial-scale=1'>"
                    "<title>Gitleaks findings</title><style>body{font:15px system-ui;margin:24px;color:#172033}"
                    "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd2db;padding:8px;"
                    "text-align:left;overflow-wrap:anywhere}th{position:sticky;top:0;background:#e8edf5}"
                    "tr:nth-child(even){background:#f4f6fa}td:nth-child(3){min-width:220px}"
                    "</style><h1>Gitleaks findings</h1><p>Current snapshot findings are listed first. "
                    "History may include the same occurrences. No secret values or matched text are retained. "
                    "Inspect the indicated file and commit locally; rotate confirmed credentials.</p>"
                    f"<p>Rows: {len(ordered)}</p><table><thead><tr>{headings}</tr></thead><tbody>"
                    + "".join(rows) + "</tbody></table></html>")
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
    document = write_report(args.output, args.mode, results.values())
    try:
        encrypt_report(args.output, document, details, password, archiver)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
        print("Encrypted report creation or verification failed. No plaintext report was uploaded.", flush=True)
        return 2
    if any(count["error"] or count["pending"] for count in document["counts"].values()):
        print("Audit incomplete: one or more scans failed. See the report.", flush=True)
        return 2
    if any(document["findings"].values()):
        print("::warning::Potential secrets detected. Download the encrypted findings report.", flush=True)
    else:
        print("No potential secrets detected in the selected scope.", flush=True)
    # Findings are audit results, not technical failures.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
