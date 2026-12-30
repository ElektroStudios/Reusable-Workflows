"""Read-only public repository secret audit; never publish raw Gitleaks findings."""

import argparse
import concurrent.futures
import json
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
    selected = []
    for entry in repositories:
        if requested and entry["name"].casefold() != requested.casefold():
            continue
        if entry["archived"] and not include_archived:
            continue
        if entry["fork"] and not include_forks:
            continue
        selected.append(entry)
    if not selected:
        raise ValueError("No matching public repositories selected.")
    return selected


def child_environment():
    # Do not let cloned content or the scanner inherit API credentials.
    environment = {key: value for key, value in os.environ.items()
                   if key not in ("GH_TOKEN", "GITHUB_TOKEN", "GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML")
                   and not key.startswith("GIT_CONFIG_")}
    environment.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
                       GIT_CONFIG_GLOBAL=os.devnull, GIT_LFS_SKIP_SMUDGE="1")
    return environment


def run_quiet(arguments, directory, timeout):
    return subprocess.run(arguments, cwd=directory, env=child_environment(),
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=False).returncode


def scan_repository(owner, entry, mode, scanner):
    name = entry["name"]
    result = {"repository": f"{owner}/{name}", "archived": entry["archived"],
              "fork": entry["fork"], "status": "error", "findings": None}
    stage = "clone"
    try:
        # Bare clones do not check out files, run repository scripts, or fetch submodules.
        # Full clones include reachable branch/tag history. Shallow clones treat HEAD as a root.
        with tempfile.TemporaryDirectory(prefix="secret-audit-") as directory:
            root = Path(directory)
            clone = root / "repository.git"
            args = ["git", "-c", "core.hooksPath=/dev/null", "clone", "--bare", "--quiet"]
            if mode == "current":
                args.extend(["--depth=1", "--single-branch", "--no-tags"])
            else:
                args.append("--no-single-branch")
            args.extend(["--", f"https://github.com/{owner}/{name}.git", str(clone)])
            if run_quiet(args, root, 600) != 0:
                result["error"] = "clone-failed"
                return result
            stage = "refs"
            refs = run_quiet(["git", "-C", str(clone), "show-ref", "--quiet"], root, 30)
            if refs == 1:
                result.update(status="empty", findings=0)
                return result
            if refs != 0:
                result["error"] = "ref-check-failed"
                return result
            stage = "scan"
            report = root / "raw.json"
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
                result["error"] = "scanner-failed"
                return result
            if not report.is_file():
                if code == 0:
                    result.update(status="clean", findings=0)
                else:
                    result["error"] = "missing-report"
                return result
            findings = json.loads(report.read_text(encoding="utf-8"))
            if not isinstance(findings, list) or (code == FINDINGS_EXIT) != bool(findings):
                result["error"] = "inconsistent-report"
                return result
            # Only counts are retained. Even a redacted report can expose a secret's location.
            result.update(status="findings" if findings else "clean", findings=len(findings))
            return result
    except subprocess.TimeoutExpired:
        result["error"] = f"{stage}-timeout"
    except (OSError, ValueError):
        result["error"] = f"{stage}-error"
    return result


def write_report(output, mode, results):
    results = sorted(results, key=lambda item: item["repository"].casefold())
    counts = {status: sum(item["status"] == status for item in results)
              for status in ("clean", "findings", "empty", "error", "pending")}
    document = {"schemaVersion": 1, "mode": mode, "repositories": len(results),
                "counts": counts, "findings": sum(item["findings"] or 0 for item in results),
                "results": results}
    output.mkdir(parents=True, exist_ok=True)
    temporary = output / "SUMMARY.tmp"
    temporary.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    temporary.replace(output / "SUMMARY.json")
    lines = ["# Gitleaks public repository audit", "",
             f"Mode: **{mode}**", "",
             f"Repositories: {len(results)} | Clean: {counts['clean']} | "
             f"Findings: {counts['findings']} | Empty: {counts['empty']} | "
             f"Errors: {counts['error']} | Pending: {counts['pending']}", "",
             "| Repository | Status | Findings |", "| --- | --- | ---: |"]
    for item in results:
        count = item["findings"] if item["findings"] is not None else "-"
        status = item["status"]
        if item.get("error"):
            status += f" ({item['error']})"
        lines.append(f"| {item['repository']} | {status} | {count} |")
    lines.extend(["", "Only counts are published. Raw findings and secret locations are not retained.",
                  "A finding is not proof of an active credential; a clean scan is not a guarantee of absence.", ""])
    markdown = "\n".join(lines)
    temporary = output / "SUMMARY.tmp"
    temporary.write_text(markdown, encoding="utf-8")
    temporary.replace(output / "SUMMARY.md")
    return document


def boolean(value):
    if value not in ("true", "false"):
        raise argparse.ArgumentTypeError("Expected true or false.")
    return value == "true"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repository", default="")
    parser.add_argument("--mode", choices=("history", "current"), default="history")
    parser.add_argument("--include-archived", type=boolean, default=True)
    parser.add_argument("--include-forks", type=boolean, default=False)
    parser.add_argument("--scanner", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    scanner = str(Path(args.scanner).resolve(strict=True))
    entries = select(discover(args.owner, os.environ.get("GH_TOKEN")), args.repository,
                     args.include_archived, args.include_forks)
    results = {entry["name"]: {"repository": f"{args.owner}/{entry['name']}",
                              "archived": entry["archived"], "fork": entry["fork"],
                              "status": "pending", "findings": None}
               for entry in entries}
    write_report(args.output, args.mode, results.values())
    # Bound disk, CPU and network use; each repository is scanned in its own temporary directory.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        futures = {executor.submit(scan_repository, args.owner, entry, args.mode, scanner):
                   entry["name"] for entry in entries}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            results[name] = future.result()
            write_report(args.output, args.mode, results.values())
            print(f"Completed: {name}", flush=True)
    report = write_report(args.output, args.mode, results.values())
    if report["counts"]["error"] or report["counts"]["pending"]:
        return 2
    return 1 if report["counts"]["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
