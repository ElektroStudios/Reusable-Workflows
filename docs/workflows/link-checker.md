# Link Checker

[Repository overview](../../README.md) | [Workflow source](../../.github/workflows/link-checker.yml)

A read-only audit of public HTTP and HTTPS links in the current default branch of every selected public repository. No caller workflows, PATs, passwords or modifications to application repositories are required.

## Run the audit

Open **Actions > Link Checker > Run workflow**. The scheduled scan runs every Wednesday at 04:47 UTC (05:47 CET / 06:47 CEST in mainland Spain). Scheduled runs check only root README files by default, including archived repositories but excluding forks.

| Input | Default | Description |
| --- | --- | --- |
| repository | empty | Check every selected public repository, or enter one repository name to check only that repository. Named selection overrides fork and archive filters. |
| scope | 📄 README only (recommended) | Check only root README files. Choose 📚 All Markdown manually to include every tracked Markdown document (.md, .markdown, .mdown, .mkd), including nested and generated documentation. Large repositories may contain hundreds of thousands of URLs. |
| include-archived | true | Include archived repositories in the global scan. |
| include-forks | false | Include owned public forks in the global scan. |

Manual run names identify the selected scope and, when provided, the repository. Scheduled runs are labelled 🕒 Weekly scheduled scan. The descriptive scope choices are mapped to the original `readme-only` and `all-markdown` command-line values.

## Read the report

The run summary has a direct download link to the **link-checker-report** artifact. Extract its ZIP and open **REPORT.html**. Every selected repository is listed. Search by repository or URL, filter by scan status, and navigate 20 broken link locations per page. Each result links to the source Markdown block in the exact scanned commit. REPORT.json contains the same information for automation.

A broken link is reported only when GitHub REST confirms a path is absent from an immutable commit using a successful complete parent-directory listing, or two GET requests both return HTTP 410 Gone outside GitHub. Repeated HTTP 404 alone is not proof of absence; such responses are counted as unverified. Standard GitHub repository, stargazer, watcher, fork and default archive routes are verified using public repository discovery metadata or an existing Git commit, not anonymous browser requests. Other GitHub paths returning 404 are checked against the public REST resource where supported. API access failures, unsupported browser-only pages and inaccessible attachments are not declared broken. Authentication failures, rate limits, DNS/TLS errors, timeouts, redirects that cannot be followed, and other HTTP responses are unverified, not broken. Their counts remain visible per repository, without a long list of uncertain URLs. A green run means the scan completed, not that every link is reachable; repository/file collection errors cause failure. Reports are retained for seven days.

## Coverage and safety

The checker uses a CommonMark parser, checks rendered HTTP(S) links and images (including reference links, raw HTML anchors/images and bare HTTP(S) URLs), and ignores fenced code, inline code and comments. Only the current default branch is inspected. Relative file links, URL fragments/anchors, non-Markdown documents, mailto links, and historical commits are outside this workflow's scope. Source line numbers refer to the Markdown block, not necessarily the exact inline character.

The scanner shallow-clones public repositories without checking out or executing code. The default README-only mode uses a partial clone and a non-recursive root tree listing, fetching only the selected README blobs. Source files such as .vb and .cs are never parsed, in either scope. It deduplicates URLs across repositories before making network requests. Example domains, unsafe destinations, nonstandard ports, credential-bearing URLs and certain state-changing endpoints are excluded. DNS answers must be public, and each connection uses a validated IP address while retaining normal TLS hostname verification. Redirects are checked again. Requests have no authentication, cookies or referrer; requests are limited per host and stop for a host after HTTP 429 or five consecutive HTTP 403 responses. Remaining URLs for that host are counted as not checked, not as successful checks or broken links. Displayed URLs omit query strings. The GitHub token is used only for repository discovery and fixed GitHub REST API requests. API redirects are not followed with the token; responses are cached and API requests stop after rate-limit or forbidden responses.

Markdown files larger than 4 MiB or unreadable files are reported as incomplete, not silently counted as clean. The job prints collection progress as repositories complete, plus a heartbeat every ten seconds during quiet periods. The HTTP phase logs the total unique URLs and hosts, completed checks, percentage, result counts, active checks and elapsed time. It uses up to 24 concurrent URL checks distributed across hosts, at most two per initial host, while retaining per-destination request limits. There is no application-level time budget in either scan mode. The checker processes every selected URL unless a host is suspended or GitHub Actions stops the job. Per-request timeouts and host request limits still apply. URLs not checked due to suspended hosts are counted separately and produce a warning, not a failed run. Repository collection errors, unreadable documents and URLs unexpectedly left unscheduled still cause failure. The run summary explicitly identifies incomplete coverage. GitHub-hosted runners remain subject to the platform's job duration limit. The log shows the ten repositories and hosts with the most unique URLs, and progress is printed at ten-second intervals instead of flooding the log on bulk deferrals. A host may return 404 to bots or intentionally hide private resources. Repeated 404s therefore remain unverified unless independently confirmed. This intentionally prioritizes avoiding false positives over reporting every potentially dead URL; an unverified result is not proof that the URL works. Soft 404 pages returning 200 and client-side routes are not detected.

The workflow uses a pinned Python Markdown parser and standard-library network checks, rather than a third-party JavaScript action. Checkout and artifact upload are pinned to Node.js 24 actions.
