# Reusable Workflows

Reusable GitHub Actions for Windows desktop application distribution with Inno Setup.

## Features

- Build application binaries in the caller repository using its own build system.
- Detect the release version from the executable's Windows file version. A fourth component of zero is omitted (e.g. `2.5.8.0` becomes `2.5.8`).
- Extract exactly one matching version section from a UTF-8 Markdown changelog, including headings such as `## v2.5.8 *(current)* 🆕`. Preserve the body and its nested headings.
- Extract a source ZIP containing a single root ISS file and its original copy under `{tmp}`. Require empty `{app}` and `Output` directories (if present).
- Update `#define Version` while preserving the original script encoding and line endings, then copy the updated bytes into `{tmp}`. Verify both copies.
- Build the installer with Inno Setup and generate an updated source ZIP with no application binaries or compiled installer, a mandatory application binaries ZIP, and SHA-256 checksums.
- Upload a preview artifact containing the distribution files and release notes. Optionally create a draft release with the exact source commit as its target. Never automatically publish.
- Leave source repositories, existing tags and releases untouched. If a tag or release already exists, draft creation fails.

## Quick start

1. Place `.github/workflows/inno-setup-release.yml` in this repository's default branch (`main`).
2. In your application repository, create `.github/workflows/release.yml` using the example in `examples/winamp-song-sender.yml`. Adapt the build steps, source ZIP, changelog, executable and asset prefix as appropriate.
3. Ensure repository Actions settings allow the referenced workflow and actions. The release job requires `contents: write`; the application build and installer compilation only require read access.
4. Open Actions → Publish Release → Run workflow. Select `build-only` first. Click **Download release preview** in the completed run's Summary and inspect the installer and `release-notes.md`.
5. For a new version, update the application assembly version and changelog, commit the changes, and select `draft`. Open Releases, inspect and test the draft assets, then publish manually when ready. An existing tag or release is never overwritten. If a failed draft upload leaves a partial draft, review or delete it before retrying.

## Caller contract

The caller builds the application and uploads its distributable directory contents as an Actions artifact named `application` (or passes a different `artifact-name`). The executable must be inside that artifact. The installer and application ZIP always contain the supplied application files after excluding PDB files and compiler-generated .NET XML documentation. Other XML files are preserved. The installer ZIP and changelog are read from the same commit that triggered the workflow. The ISS convention is a single `#define Version "..."`, one root `.iss` file, and a corresponding copy under `{tmp}`. Custom layouts and multiple installers are outside the initial contract.

The central workflow currently uses Windows Server 2022 and its preinstalled Inno Setup 6 compiler. The example caller uses the same Windows/Visual Studio runner as Winamp Song Sender's existing CI. Compiler and runner updates may require compatibility review. The example references `@main` for bootstrap convenience; use a reviewed immutable commit SHA or a version tag for production. The workflow never requests user credentials or personal access tokens.

## Output

- `PREFIX.VERSION.setup.exe`
- `PREFIX.VERSION.zip` (application binaries; always generated)
- `PREFIX.VERSION.inno-source.zip` (updated original installer sources)
- `SHA256SUMS.txt`
- `release-notes.md` (preview artifact only, used as the draft release description)

The original source ZIP remains unchanged in Git. Its updated version is a distribution asset. No automatic source commits are created.

## Validation status

Initial preparation and changelog parsing are covered by local fixture tests against the provided installer source archive. A live Windows Actions run is required to validate MSBuild, Inno Setup compilation and draft release creation end to end.
