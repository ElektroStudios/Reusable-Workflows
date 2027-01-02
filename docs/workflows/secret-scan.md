# Secret Scan

[Repository overview](../../README.md) | [Workflow source](../../.github/workflows/secret-scan.yml) | [Gitleaks CLI](https://github.com/gitleaks/gitleaks)

A centralized, read-only audit of public repositories owned by the account that hosts this workflow. A single run produces both current and historical findings, with actionable locations in an encrypted report. No caller workflows or Gitleaks licenses are required.

## One-time setup

Create a **repository Actions secret** named `GITLEAKS_REPORT_PASSWORD` in this central repository (**Settings > Secrets and variables > Actions > New repository secret**). Choose any nonempty password supported by 7-Zip. No additional length or character restrictions are imposed by the workflow; the value is used unchanged. A strong unique password is recommended. Keep the password in your password manager; GitHub does not display the secret value after saving it. Do not reuse a service credential. You do not need to configure any other repository.

The audit stops before scanning if this secret is missing or empty. This prevents a count-only audit that cannot be investigated.

## Running the audit

Open **Actions > Secret Scan > Run workflow** on the default branch. The scheduled run executes every Monday at 04:23 UTC (05:23 CET / 06:23 CEST in mainland Spain). GitHub may delay scheduled runs, and public repositories can have scheduled workflows disabled after 60 days without repository activity.

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| repository | string | empty | Scan all selected public repositories, or enter one repository name without the owner. An explicit repository overrides the archived and fork filters. |
| mode | choice | 🔍 Full scan (recommended) | Scan the current default branch snapshot and reachable Git history in one run. Choose 🕰️ History only to scan reachable commits, or 📄 Current files only to scan the latest default-branch snapshot. |
| include-archived | boolean | true | Include archived public repositories in global scans. |
| include-forks | boolean | false | Include public forks owned by the account in global scans. |

The scheduled run uses the defaults: archived repositories are included and forks are excluded. The GitHub REST API is paginated, so new repositories are discovered automatically. Private repositories are always excluded; never grant a broad personal access token to this public workflow.

Manual run names identify the selected scan mode and, when provided, the repository. Scheduled runs are labelled 🕒 Weekly scheduled scan. The descriptive mode choices are mapped to the original `both`, `history`, and `current` command-line values.

## Reading the results

1. Open the completed workflow run's **Summary** page. Separate totals for current and historical findings, scan errors and pending scans are shown first. Repositories requiring attention are listed before clean repositories, with fork and archive labels.
2. Under **Artifacts**, download **secret-audit** and extract the outer ZIP.
3. Open and extract **FINDINGS.7z** using [7-Zip](https://www.7-zip.org/) and the password saved in the repository secret.
4. Open **FINDINGS.html** in a browser. The offline dashboard lists every selected repository, including clean and incomplete scans. Use the repository search and status filter, then select a repository to see its findings. Candidate groups and locations are paginated; use the classification, scope and text filters to narrow the results. Identical candidate values are grouped across repositories, commits and scan scopes. Only unresolved candidates are included in the dashboard and JSON. Known non-secret occurrences are removed before counting, grouping and reporting. Expand a group to see each location and click its file link to inspect the commit on GitHub. A test path alone is not a reason to classify a finding as harmless. **FINDINGS.json** provides the same information for programmatic analysis.

The unencrypted SUMMARY.json and SUMMARY.md contain aggregate unresolved occurrence counts and totals of distinct unresolved candidates; occurrence counts are not counts of distinct credentials. No grouping digest is exported. Findings from current and history can overlap; do not subtract or add their counts to infer unique or historical-only secrets. Review the current snapshot first, then inspect history for potentially exposed old credentials. Rotate or revoke confirmed secrets; do not assume findings are authentic or active.

| Scan status | Meaning |
| --- | --- |
| clean | No unresolved findings detected. |
| findings | One or more potential secrets detected. |
| empty | No Git refs to scan. |
| error | Clone, scan or report processing failed. |
| pending | Scan did not finish. |

A green workflow means the audit and encrypted report completed successfully, not that no secrets were found. Findings generate a warning, not a technical failure. Scan errors and encryption failures cause a red run. Reports are retained for seven days. A cancelled or timed-out job may not be able to upload a report.

## Implementation and security

The workflow installs Gitleaks 8.30.1 using its pinned Linux x64 release archive and verifies the SHA-256 digest before extracting the executable. It uses the official CLI.

The scanner creates temporary bare clones (no checkout, hooks, application execution, or submodule fetching). In both mode, one full clone provides reachable branch/tag history and a local shallow clone provides the current default branch snapshot. It uses built-in Gitleaks rules instead of repository-specific ignore settings. At most two repositories are cloned and scanned at once. Operations have timeouts.

The discovery token and report password are not inherited by scanner or Git subprocesses. The audit never writes to the scanned repositories, verifies credentials against external services, or revokes secrets.

The detailed report retains location metadata and review priority, not secret values, matched text or commit messages. Raw scanner JSON exists briefly only in a private temporary directory; it is read locally to group identical candidate values using an ephemeral keyed HMAC, then deleted immediately. The HMAC key and digests are never exported. No candidate is sent to any external verification service. Source-context classification reads immutable Git blobs locally, checks the exact matched value and its context, and recognizes known public identifiers, literal placeholders, documented test fixtures and explicit checksum metadata. It does not exclude repositories, entire files, generic rules or arbitrary hexadecimal strings. Manually reviewed false positives are also matched by repository, exact commit, path, rule and line range in scripts/secret-reviewed-locations.json. The exact reviewed source ranges also have SHA-256 fingerprints in scripts/secret-reviewed-source.json, scoped to the same repository, file and rule, so an unchanged range stays excluded even when its line number or commit changes. A modified range or unrelated file is not exempted by these fingerprints. Source-context rules continue to recognize the same non-secret patterns in later revisions. Reviewed occurrences are removed before any report or public count is generated; other occurrences of the same candidate remain reviewable. Missing or unavailable context is left unverified. Specific rule matches are prioritized but not verified active; generic matches remain uncertain. Location metadata is sensitive, so it is written to a temporary directory, encrypted in a 7-Zip AES-256 archive with encrypted headers, and verified before the archive is uploaded. Raw reports and unencrypted detailed reports are not uploaded or logged. A weak password can undermine encryption; use a random password and keep it private.

## Limitations

Findings are potential secrets, not proof that credentials are authentic or active. A clean result means no unresolved findings were reported, not proof that no secrets exist. No static scanner can guarantee zero false positives or false negatives, especially for new opaque credentials. This audit does not scan Git LFS objects, nested archives, binary payloads, private repositories, issues, pull request discussions, release assets, or commits no longer reachable through the fetched Git refs. History mode can repeat existing findings on every run until the underlying issue is resolved. No automatic history modification or issue creation is performed.

## Validation

The existing workflow validation CI runs tests for pagination, scope filtering, report sanitization, error handling and password validation. It also runs real CLI integration tests on a synthetic Git repository for both scopes and verifies that the encrypted HTML/JSON report can be decrypted with the correct password but not with an incorrect password.
