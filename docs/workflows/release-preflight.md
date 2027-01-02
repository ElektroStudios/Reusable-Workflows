# Release Preflight

[Repository overview](../../README.md) | [Workflow source](../../.github/workflows/release-preflight.yml) | [Complete caller example](../../examples/winamp-song-sender.yml)

Run this reusable workflow before compiling an application. It runs on an Ubuntu-hosted runner, requires only read access and never builds, tags, publishes or modifies the repository.

## Inputs

| Input | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| installer-archive | string | No | empty | Repository-relative Inno Setup source ZIP; required unless portable-only is true. |
| portable-only | boolean | No | false | Explicitly omit installer validation for portable distributions. |
| changelog-path | string | Yes | | Repository-relative UTF-8 changelog. |
| executable | string | Yes | | Main executable or DLL name in the distribution; used to identify a matching .NET project. |
| version-source | string | No | empty | Repository-relative Python source file containing a literal version assignment. |
| version-variable | string | No | APP_VERSION | Name of the Python version variable. |
| replace-app-payload | boolean | No | false | Allow a legacy installer archive containing an old application payload. |
| mode | string | No | build-only | build-only or draft. |

File paths are resolved case-insensitively to match Windows callers; missing or ambiguous paths are rejected.

## Checks

1. Read the first numeric release heading in the changelog, ignoring fenced code. Legacy two-component headings are normalized to three components. Require exactly one nonempty section for that version.
2. Compare the changelog version against the application's literal source version when it can be identified unambiguously. Python projects can specify the exact version source and variable. For .NET projects, inspect FileVersion or AssemblyFileVersion from the matching project. Imported, conditional or generated versions may require the post-build comparison.
3. Unless portable-only is true, require the installer archive and validate its existence, ZIP integrity, entry paths, root ISS, embedded ISS copy and Version definition. Reject unexpected old application binaries unless explicitly allowed. Portable mode rejects installer source and replacement payload inputs.
4. In draft mode, query existing tags and releases (including drafts). Reject duplicate numeric versions, including equivalent legacy version spellings. In build-only mode, rebuilding an existing version is allowed.

## Output

The workflow exposes the expected normalized version as the output named version. Make the build job depend on the preflight job, then pass the output to the Inno Setup Release workflow as expected-version. For portable distributions, set portable-only to true, omit the installer archive and pass the output to the [Portable Release workflow](portable-release.md) instead. Both workflows compare the actual compiled version with the preflight version before packaging.

A preflight failure prevents compilation when the caller uses needs: preflight. Preflight cannot prove the final binary version if the build generates or overrides its version; the post-build version check remains mandatory.

## Usage

See the [complete caller example](../../examples/winamp-song-sender.yml). For .NET, collect restored project.assets.json files using the [shared dependency metadata action](../../.github/actions/collect-release-dependencies/action.yml) in the build job so the release workflow can use them for SPDX generation.

No personal access token or extra repository secrets are required. The GitHub Actions token is used read-only to check tags and releases.

## Limitations

This validates release metadata and, for installer distributions, the installer source archive before compilation. It does not evaluate arbitrary MSBuild property expressions, compile an installer or test installation. Those operations are handled by the build and Inno Setup release workflows.
