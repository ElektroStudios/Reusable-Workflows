# Inno Setup Release

[Repository overview](../../README.md) | [Workflow source](../../.github/workflows/inno-setup-release.yml) | [Caller example](../../examples/winamp-song-sender.yml)

## Overview

Prepares Windows application distribution files from an existing build artifact and, when requested, creates a draft GitHub release. The caller is responsible for compiling and testing the application using its own build system.

The workflow does not automatically publish a release or commit changes to the caller repository. When invoked with the version output from [Release Preflight](release-preflight.md), it also generates a file inventory and an SPDX SBOM, tests the installer in a separate Windows runner and optionally records GitHub artifact attestations.

## Prerequisites

- A caller workflow that uploads compiled application files as a GitHub Actions artifact.
- A main Windows executable or DLL. It must contain a numeric Windows file version unless the caller supplies `release-version`.
- A UTF-8 Markdown changelog with exactly one nonempty section matching the release version.
- An Inno Setup source ZIP containing exactly one root ISS script, one corresponding copy under `{tmp}`, and a single `#define Version "..." `.
- No files under `Output` in the source archive. By default, `{app}` must also be empty or absent. For legacy archives containing application files, explicitly enable `replace-app-payload` and stage any required supplementary files in the caller's application artifact.
- Access to the reusable workflow and its required GitHub Actions. The runner is currently `windows-2022`, using its preinstalled Inno Setup 6 compiler.

## Inputs

Repository file paths are relative to the caller repository root; the executable path is relative to the downloaded application artifact.

| Input | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `installer-archive` | string | Yes | — | Path to the Inno Setup source ZIP. |
| `changelog-path` | string | Yes | — | Path to the UTF-8 Markdown changelog. |
| `executable` | string | Yes | — | Main executable or DLL path relative to the root of the application artifact. Its existence is always verified; its Windows file version is used when no explicit version is provided. |
| `release-version` | string | No | empty | Explicit release version supplied by the caller, for example from Python package metadata. Accepts three or four numeric components; existing version normalization still applies. |
| `expected-version` | string | No | empty | Version returned by the preflight job. Enables the inventory, SBOM and installer smoke tests; the built version must match. |
| `attest-artifacts` | boolean | No | `false` | Sign provenance for both public binaries and the portable ZIP SBOM. Requires a nonempty expected-version and supported repository visibility/plan. |
| `remove-dotnet-development-files` | boolean | No | `true` | Remove PDB symbols and compiler-generated .NET XML documentation. Disable for non-.NET distributions that have already been pruned and validated by their own build system. |
| `asset-prefix` | string | Yes | — | Distribution filename prefix, without version; spaces are allowed. |
| `installer-name-format` | string | No | `{prefix}.{version}.setup.exe` | Installer filename template. |
| `archive-name-format` | string | No | `{prefix}.{version}.zip` | Application ZIP filename template. |
| `source-archive-name-format` | string | No | `{prefix}.{version}.inno-source.zip` | Updated installer source ZIP filename template (Actions preview only). |
| `artifact-name` | string | No | `application` | Name of the intermediate artifact containing the compiled application. |
| `mode` | string | No | `build-only` | Either `build-only` or `draft`. |
| `require-virustotal` | boolean | No | `false` | Require VirusTotal scanning; reject a missing API key before packaging. |
| `replace-app-payload` | boolean | No | `false` | Discard all original files and subdirectories under `{app}` in a legacy source archive, replacing them with the caller's staged application files. The tracked ZIP is not modified. |

VirusTotal scanning requires an Actions secret named `VT_API_KEY` in the calling repository, forwarded explicitly via the job-level `secrets` mapping. Set `require-virustotal: true` to fail immediately if the key is absent. Legacy callers without a key or this requirement remain supported; their job summary explicitly states that no reports were generated. No personal access token is required. The caller must allow `contents: read` for preparation and `contents: write` if creating a draft release. When enabling attestations, grant `attestations: write` and `id-token: write` on the calling release job. Public repositories support attestations; private/internal repositories require GitHub Enterprise Cloud. The updated caller example enables attestations for public repositories only.

## Usage

The following example assumes a preceding job named `build` uploads the application artifact. The complete [Winamp Song Sender example](../../examples/winamp-song-sender.yml) includes that job and the manual trigger.

```yaml
jobs:
  release:
    needs: build
    permissions:
      contents: write
    uses: ElektroStudios/Reusable-Workflows/.github/workflows/inno-setup-release.yml@main
    secrets:
      VT_API_KEY: ${{ secrets.VT_API_KEY }}
    with:
      require-virustotal: true
      # Repository-relative paths to the installer sources and changelog.
      installer-archive: '# Inno Setup source-code.zip'
      changelog-path: 'Docs/CHANGELOG.md'

      # Main executable in the uploaded application artifact.
      executable: 'Winamp Song Sender.exe'

      # Prefix and formats for generated distribution filenames.
      asset-prefix: 'Winamp Song Sender'
      installer-name-format: '{prefix} {version} SETUP.exe'
      archive-name-format: '{prefix} {version} PORTABLE.zip'
      source-archive-name-format: '{prefix} {version} INNO-SOURCE.zip'

      # Artifact uploaded by the preceding build job.
      artifact-name: application

      # Prepare files without creating a release.
      mode: build-only
```

## Enhanced release verification

Use the complete caller example to run preflight before the build, collect dependency metadata during the build, and pass `expected-version: ${{ needs.preflight.outputs.version }}` to the release job. The composite action uploads `release-dependencies` (resolved `Source/**/project.assets.json` files) for one day; a marker is included for projects without NuGet assets. The release job compares the actual built version to the validated version.

- **File inventory:** `metadata/FILE-INVENTORY.json` lists every file in the cleaned portable payload, including relative path, byte size, SHA-256, PE machine, effective architecture (including managed AnyCPU flags), Windows file version and product version where available. Non-PE files have no PE architecture or version.
- **SBOM:** Microsoft SBOM Tool 4.1.13 generates `metadata/SBOM.spdx.json` (SPDX 2.2), using the portable payload, source checkout and collected NuGet metadata. Source-based detection can include build/test dependencies and may miss manually bundled or frozen dependencies; it is not a guarantee of exhaustive runtime component coverage.
- **Installer smoke test:** a fresh Windows runner downloads the preview, silently installs into an isolated temporary directory, validates the main binary by hash, compares matching installed paths against the inventory, runs the uninstaller and checks that application binaries are gone. Missing original-relative-path entries are reported because installer components and paths can differ. The test does not launch the application, validate GUI behavior, or prove that registry entries and files outside the installation directory are removed. A required reboot or custom installer layout may require project-specific adaptation. Logs and `INSTALLER-TEST.json` are in a separate `installer-test-VERSION` artifact for seven days.
- **Attestations:** after the installer test passes, GitHub signs provenance for the installer and portable ZIP, and a separate SBOM attestation for the ZIP. Both `build-only` and `draft` generate attestations when enabled, without creating tags in build-only mode. Attestations are not Windows Authenticode signatures. Verify the files with `gh attestation verify FILE --repo OWNER/REPO` or add `--predicate-type https://spdx.dev/Document` for the ZIP SBOM attestation.

- **VirusTotal:** the final installer and portable ZIP are submitted for public analysis (or an existing SHA-256 report is reused). Links are included in the job summary and release notes in both modes. API failures or missing reports block preparation when scanning is enabled. Reports can still be processing; detections do not automatically block draft creation. Only enable scanning for files intended for public distribution because submissions are shared with VirusTotal.

An unsuccessful required verification or attestation blocks draft creation. Only the original two distribution files are attached to a draft; metadata stays in the Actions preview and attestations are stored by GitHub.

## Filename customization

Each project can independently customize its filenames in the caller workflow. The optional format inputs accept literal text and the two placeholders `{prefix}` (the value of `asset-prefix`) and `{version}` (the detected distribution version). The version itself is not changed.

For filenames with spaces and no `v` version prefix, use the following caller configuration:

```yaml
asset-prefix: 'NET Assembly Info'
installer-name-format: '{prefix} {version} SETUP.exe'
archive-name-format: '{prefix} {version} PORTABLE.zip'
source-archive-name-format: '{prefix} {version} INNO-SOURCE.zip'
```

With version `1.3.0`, these formats generate `NET Assembly Info 1.3.0 SETUP.exe`, `NET Assembly Info 1.3.0 PORTABLE.zip` and `NET Assembly Info 1.3.0 INNO-SOURCE.zip` locally. GitHub may normalize asset names (including spaces) when attaching them to a release. To retain the exact historical dotted names, use dots literally in the prefix and formats.

Names must begin with an ASCII letter or digit and may contain ASCII letters, digits, spaces, dots, underscores, hyphens and parentheses. Names cannot contain directory separators, unresolved placeholders, reserved Windows device names, trailing spaces or dots, or exceed 255 characters. The installer must end in `.exe`; both archives must end in `.zip`. Invalid names stop preparation before compilation.

Omitting the format inputs preserves the existing default naming convention. The source archive format never controls a public release attachment. Only the resolved installer and application ZIP names are used for draft publication.

## Execution modes

| Mode | Behavior |
| --- | --- |
| `build-only` | Generate all distribution files and upload a preview artifact. No tag or release is created. Existing released versions can be tested. |
| `draft` | Generate the same preview artifact and create a draft release targeting the source commit. An existing tag or release for that version is rejected. Publication remains manual. |

Using the example caller, open **Actions → Publish Release → Run workflow** and select the mode. After a successful run, use **Download release preview** in the run's Summary. For draft mode, review the resulting draft under Releases before publishing it.

## Processing

1. Download the caller's application artifact, verify the selected executable exists and use the explicitly supplied `release-version` or read the executable's Windows file version. A fourth component of zero is omitted (for example, `2.5.8.0` becomes `2.5.8`).
2. Extract exactly one matching version section from the changelog, preserving its nested headings and Markdown content. Headings such as `## v2.5.8 *(current)* 🆕` are supported. A legacy `v1.3` heading also matches distribution version `1.3.0`, without changing the distribution version. Multiple matching sections are rejected.
3. If `remove-dotnet-development-files` is enabled (the default), exclude PDB files recursively and XML files whose basename matches an EXE or DLL in the same directory (case-insensitive), even when their XML content is malformed. Also exclude XML files identified as .NET documentation by their parsed structure (a `doc` root containing `assembly/name` or `members`). Other XML files and application configuration files are retained. If disabled, the staged application is packaged without this cleanup. The original build artifact is not modified.
4. Extract and validate the installer source archive. Update the main ISS version while preserving its encoding and line endings, synchronize the corresponding ISS under `{tmp}` byte for byte, and create an updated source ZIP without application binaries. When `replace-app-payload` is enabled, discard the original `{app}` contents before extracting or repacking; the caller must explicitly supply any supplementary files it needs.
5. Populate `{app}` with the filtered application files, create the application ZIP, and compile the installer with Inno Setup.
6. Generate SHA-256 checksums, upload the release preview and add its download URL to the job summary.
7. In draft mode only, create a draft release containing exactly two uploaded assets: the installer and the application ZIP. Use the version-specific notes as the release description. Installer sources and checksums remain in the Actions preview only.

## Generated files

The paths below use the default filename formats. Custom formats change the filenames, not their purpose or whether they are attached to a release.

| Path inside the preview artifact | Purpose | Attached to draft release |
| --- | --- | --- |
| `assets/PREFIX.VERSION.setup.exe` | Compiled Inno Setup installer. | Yes |
| `assets/PREFIX.VERSION.zip` | Application binaries and dependencies; always generated. | Yes |
| `preparation/PREFIX.VERSION.inno-source.zip` | Updated installer sources, including both synchronized ISS copies. | No |
| `SHA256SUMS.txt` | SHA-256 checksums, using paths relative to the extracted preview. | No |
| `release-notes.md` | Version-specific changelog excerpt, used as the release description. | No |
| `metadata/FILE-INVENTORY.json` | Cleaned application file inventory (when expected-version is provided). | No |
| `metadata/SBOM.spdx.json` | SPDX software bill of materials (when expected-version is provided). | No |

The preview artifact is named `release-preview-VERSION` and is retained for seven days. The source ZIP tracked by the caller is left unchanged. Only the two files in `assets/` are attached to a draft release. GitHub may also display its automatically generated repository source archives; those are not uploaded by this workflow.

## Failure behavior and limitations

- Missing or invalid inputs, missing or ambiguous changelog sections, unsafe archive entries, inconsistent installer source layouts and compilation failures stop preparation.
- Draft creation refuses existing tags or releases. If asset upload fails after draft creation, inspect the incomplete draft before retrying.
- The current implementation supports one root ISS file and one installer executable. Other layouts require a deliberate extension to this workflow.
- Runner and compiler updates can affect build compatibility. Test changes with `build-only` before using draft mode.
- GitHub may normalize asset filenames when attaching them to a release. The workflow's filename prefix controls the local distribution names before upload.

## Validation

A Windows preview build for Winamp Song Sender has completed successfully using an earlier revision of this workflow. The enhanced preflight, inventory, SBOM, installer testing and attestation steps require representative end-to-end verification. No successful Windows smoke test or attestation is claimed merely because a workflow file was committed.
