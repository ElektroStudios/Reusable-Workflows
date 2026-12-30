# Secret Scan

[Repository overview](../../README.md) | [Workflow source](../../.github/workflows/secret-scan.yml) | [Gitleaks CLI](https://github.com/gitleaks/gitleaks)

A centralized, read-only audit of public repositories owned by the account that hosts this workflow. No caller workflows, repository secrets, API keys, or Gitleaks licenses are required.

## Running the audit

Open **Actions > Secret Scan > Run workflow** on the default branch. The scheduled run executes every Monday at 04:23 UTC (05:23 CET / 06:23 CEST in mainland Spain). GitHub may delay scheduled runs, and public repositories can have scheduled workflows disabled after 60 days without repository activity.

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| repository | string | empty | Scan all selected public repositories, or enter one repository name without the owner. |
| mode | choice | history | Scan reachable Git history or the current default branch snapshot. |
| include-archived | boolean | true | Include archived public repositories. |
| include-forks | boolean | false | Include public forks owned by the account. |

The scheduled run uses the defaults. The GitHub REST API is paginated, so new repositories are discovered automatically. Private repositories are always excluded; never grant a broad personal access token to this public workflow.

## Implementation and security

The workflow installs Gitleaks 8.30.1 using its pinned Linux x64 release archive and verifies the SHA-256 digest before extracting the executable. It uses the official CLI, not a separately licensed action.

The Python scanner creates temporary bare clones (no checkout, hooks, application execution, or submodule fetching). History mode scans patches reachable from fetched branches and tags; current mode scans the shallow default branch snapshot. It uses the built-in Gitleaks rules instead of repository-specific ignore settings. At most two repositories are cloned and scanned at once. Clone and scanner operations have timeouts and the job has an overall timeout.

The discovery token is read-only and removed from the child process environment. The audit never writes to the scanned repositories, verifies credentials against external services, or revokes secrets.

## Reports

The workflow summary and the downloadable **secret-audit** artifact contain SUMMARY.json and SUMMARY.md, including repository names, statuses and finding counts. Reports are retained for seven days. The report is updated as scans finish.

| Status | Meaning |
| --- | --- |
| clean | No findings detected. |
| findings | One or more potential secrets detected. |
| empty | No Git refs to scan. |
| error | Clone, scan or report processing failed. |
| pending | Scan did not finish. |

A nonzero number of findings fails the workflow after the audit completes. Scan errors also fail it. A completed report is uploaded even if the scanning step fails. A cancelled or timed-out job may not be able to upload its report.

Because this repository is public, raw scanner output, secret values, matched text, filenames, line numbers and commit locations are deliberately not published, even in redacted form. Raw temporary reports are discarded. To investigate a flagged repository, use the official Gitleaks CLI on a trusted local machine with access to the repository, inspect its redacted output privately, and revoke or rotate any confirmed exposed credential before considering history cleanup.

## Limitations

Findings are potential secrets, not proof that credentials are authentic or active. A clean result is not proof that no secrets exist. This audit does not scan Git LFS objects, nested archives, binary payloads, private repositories, issues, pull request discussions, release assets, or commits no longer reachable through the fetched Git refs. History mode can repeat existing findings on every run until the underlying issue is resolved. No automatic history modification or issue creation is performed.

## Validation

The existing workflow validation CI runs unit tests for pagination, scope filtering, report sanitization, and error handling. It also runs a real CLI integration test against a synthetic local Git repository, including history and current snapshot modes. No real credentials or actual repository findings are used in the test fixture.
