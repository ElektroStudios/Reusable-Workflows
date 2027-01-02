# Portable Release

[Repository overview](../../README.md) | [Workflow source](../../.github/workflows/portable-release.yml) | [Caller example](../../examples/portable-release.yml)

Prepare Windows application ZIP distributions without Inno Setup or any installer. Both modes produce a complete downloadable preview; only draft mode creates a GitHub draft release. Publication remains manual.

## Caller contract

Run [Release Preflight](release-preflight.md) with portable-only set to true, a repository-relative changelog and the main executable filename. The caller must build and test the selected commit, then upload an application artifact containing a directory per architecture (for example application/AnyCPU or application/x86 and application/x64). Each directory contains only the compiled application and its runtime dependencies. The main executable or DLL must contain a Windows file version resource. Collect restored NuGet metadata using the shared collect-release-dependencies action.

| Input | Default | Description |
| --- | --- | --- |
| changelog-path | required | Repository-relative UTF-8 changelog. |
| executable | required | Relative main binary path within each architecture directory. |
| asset-prefix | required | Product name used for ZIP filenames. |
| expected-version | required | Normalized version from preflight. |
| architectures | ["AnyCPU"] | JSON array of unique supported values: AnyCPU, x86, x64, ARM64. |
| artifact-name | application | Intermediate application artifact name. |
| remove-dotnet-development-files | true | Remove PDB and compiler-generated XML documentation; preserve other XML and runtime configuration. |
| attest-artifacts | false | Enable provenance and per-archive SPDX attestations. |
| mode | build-only | build-only or draft. |
| require-virustotal | false | Require the caller to provide VT_API_KEY. |

The caller must grant contents: read for preflight/build and contents: write for the release job, plus attestations: write and id-token: write when enabled. Forward VT_API_KEY as a reusable workflow secret to enable optional public distribution scans. Never forward a key for private or confidential builds. A missing optional key is reported explicitly.

## Outputs and validation

The workflow checks every selected binary's PE architecture and normalized FileVersion against preflight. Each archive is generated and CRC-checked independently. The release preview contains the exact public ZIPs, release notes, SHA256SUMS.txt, per-architecture file inventories, VirusTotal status and SPDX SBOMs. Files are transferred between jobs with checksums, and the complete preview is linked in the run summary for seven days. The preview metadata is not published as release assets. When enabled, attestations must succeed before a draft is created.

Public asset names use spaces: Product 1.2.3 AnyCPU PORTABLE.zip, or Product 1.2.3 x86 PORTABLE.zip and Product 1.2.3 x64 PORTABLE.zip. Draft tags use the normalized version without a v prefix. Equivalent existing legacy tags and releases are rejected before compilation in draft mode and checked again immediately before draft creation. Build-only can rebuild an already released version, but it still requires matching assembly and changelog versions.

No installer is generated or tested, and no application is launched by the packaging workflow. Tests and application-specific smoke checks belong in the caller. Archive scanning is optional and subject to VirusTotal's request and size limits. No successful antivirus scan guarantees that a file is safe.

## Manual publication

Open Actions > Publish Release > Run workflow in the application repository. Select the default build-only choice for testing, download and inspect the preview, or select the draft choice for a new version. Review the draft release and publish it manually.
