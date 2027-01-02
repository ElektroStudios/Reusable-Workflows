# Reusable Workflows

A centralized collection of reusable GitHub Actions workflows and automation components for [@ElektroStudios projects](https://github.com/ElektroStudios?tab=repositories&sort=name).

The repository is intended for general-purpose automation across projects, regardless of programming language, framework, platform or development lifecycle. Each workflow has its own purpose, configuration, documentation and usage examples.

## Workflow catalog

| Workflow&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Description |
| --- | --- |
| [Inno Setup Release](.github/workflows/inno-setup-release.yml) | Package prebuilt Windows applications, compile and test Inno Setup installers, generate distribution inventories and SBOMs, attest artifacts and prepare draft releases. [Documentation](docs/workflows/inno-setup-release.md) |
| [Portable Release](.github/workflows/portable-release.yml) | Package prebuilt Windows applications without installers, with per-architecture ZIPs, inventories, SBOMs, attestations and optional draft releases. [Documentation](docs/workflows/portable-release.md) |
| [Release Preflight](.github/workflows/release-preflight.yml) | Validate release metadata, changelog, installer sources (when required) and duplicate versions before compilation. [Documentation](docs/workflows/release-preflight.md) |
| [Secret Scan](.github/workflows/secret-scan.yml) | Weekly and manual Gitleaks audit across owned public repositories; current and historical findings in one encrypted, actionable report. [Documentation](docs/workflows/secret-scan.md) |
| [Link Checker](.github/workflows/link-checker.yml) | Weekly audit of root README links across owned public repositories, with optional manual full Markdown scanning, with a paginated report of verified broken links. [Documentation](docs/workflows/link-checker.md) |

The catalog lists implemented workflows only. Additional workflows can be introduced independently for continuous integration, testing, code quality, security, documentation, repository maintenance, deployment or other automation needs.

## Shared actions

- [Collect release dependency metadata](.github/actions/collect-release-dependencies/action.yml): transfer resolved NuGet metadata from the build job to SBOM generation.

## Getting started

1. Select a workflow from the catalog.
2. Read its documentation, including its inputs, permissions, prerequisites and outputs.
3. For callable workflows, add a caller to your project's `.github/workflows/` directory, using the corresponding example where available. Account-wide workflows such as Secret Scan and Link Checker run directly from this repository.
4. Configure the caller for your project and select the desired trigger.
5. Reference the reusable workflow at a suitable Git ref and verify the resulting Actions run.

Reusable workflows are invoked at the job level using GitHub Actions' `uses` syntax. For example, the Inno Setup Release workflow is referenced as:

```yaml
uses: ElektroStudios/Reusable-Workflows/.github/workflows/inno-setup-release.yml@main
```

This is a job-level reference, not a complete caller workflow. See the [complete example](examples/winamp-song-sender.yml) for the required configuration.

Use a reviewed commit SHA or an appropriate version tag when reproducibility is important. References to `@main` receive changes to the default branch automatically.

## Repository organization

```text
Reusable-Workflows/
├── .github/
│   └── workflows/       # Reusable workflows and repository-local automation
├── docs/
│   └── workflows/       # Documentation for individual reusable workflows
├── examples/            # Complete caller workflow examples
├── CONTRIBUTING.md      # Development and maintenance conventions
└── README.md            # Repository overview and workflow catalog
```

When needed, shared scripts, composite actions and tests may be introduced under dedicated `scripts/`, `actions/` and `tests/` directories. These directories are not required until they contain actual components.

GitHub requires callable workflow files to reside directly in `.github/workflows/`. Categories are maintained in the catalog and documentation rather than through nested workflow directories.

## Design principles

- **Focused components:** Each workflow addresses a specific automation task without imposing unrelated project conventions.
- **Explicit configuration:** Project-specific paths, parameters and policies belong in the caller, with documented inputs and defaults.
- **Composability:** Workflows can be combined with caller-defined jobs or other reusable components.
- **Predictable behavior:** Validate inputs and fail clearly when required conditions are not met.
- **Least privilege:** Grant only the permissions needed by the operation; avoid unnecessary secrets and repository mutations.
- **Compatibility:** Preserve established caller contracts and document breaking changes before adoption.
- **Maintainability:** Keep implementation, examples and workflow-specific documentation consistent. Write source comments and documentation in English.

## Extending the collection

See [CONTRIBUTING.md](CONTRIBUTING.md) for conventions when adding, modifying or validating a workflow.

## References

- [GitHub Actions documentation](https://docs.github.com/en/actions)
- [Reuse workflows](https://docs.github.com/en/actions/sharing-automations/reusing-workflows)
- [Workflow syntax](https://docs.github.com/en/actions/writing-workflows/workflow-syntax-for-github-actions)
