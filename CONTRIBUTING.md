# Contributing and maintenance

This repository hosts reusable GitHub Actions automation for multiple projects. Add new functionality as independent, documented components rather than expanding an existing workflow with unrelated responsibilities.

## Adding a workflow

1. Choose a descriptive, lower-case, kebab-case filename in `.github/workflows/`.
2. Declare the callable interface using `on.workflow_call`, including typed inputs, meaningful descriptions, and secrets or outputs only when required.
3. Keep application-specific settings in callers. Separate shared implementation from project configuration.
4. Specify runner requirements, validate inputs, handle failures explicitly and use the minimum necessary permissions.
5. Add a dedicated Markdown guide under `docs/workflows/` with the same base filename. Describe the purpose, prerequisites, inputs, outputs, permissions, examples, side effects, failure behavior and limitations.
6. Add a complete, commented caller example under `examples/` if useful. Keep examples executable when their documented prerequisites are satisfied.
7. Add the workflow to the root README catalog under its appropriate category.

GitHub does not support subdirectories for reusable workflow files. Keep workflows directly in `.github/workflows/` and organize supporting documentation by category when the collection grows.

## Implementation conventions

- Use English for source code, comments, documentation, workflow messages and commit messages.
- Use explicit input contracts, deterministic behavior, descriptive errors and appropriate validation.
- Treat caller inputs and external content as untrusted. Prefer passing values through environment variables instead of interpolating expressions directly into executable scripts.
- Do not silently ignore failures or replace required inputs with unexpected defaults.
- Avoid exposing secrets, credentials or sensitive data in logs and summaries.
- Restrict write permissions to jobs that need them. Document external actions and any required secrets.
- Use reviewed immutable references for third-party actions where practical.
- Place shared scripts, composite actions and test fixtures in dedicated directories when they are needed. Do not create speculative empty components.
- For reusable workflows invoked from another repository, remember that the default checkout targets the caller repository. Any separately hosted implementation must be retrieved explicitly at an appropriate reviewed revision.

## Compatibility and validation

Treat workflow filenames, input names, defaults, outputs and documented side effects as public interfaces. Keep existing callers working when possible. For breaking changes, document the migration and provide an intentional adoption path through suitable versioned references.

Before integrating changes, review the YAML, validate embedded scripts, test the affected workflow with representative callers, and exercise relevant error conditions. For operations that mutate external state, prefer a non-mutating test mode where the workflow supports one.

Update the workflow-specific guide, example and root catalog whenever their documented behavior changes. Do not describe unimplemented functionality as available or claim successful tests that have not been performed.
