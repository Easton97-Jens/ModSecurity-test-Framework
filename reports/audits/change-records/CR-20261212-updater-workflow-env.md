# Use the workflow environment in local updater tests

**Language:** English | [Deutsch](CR-20261212-updater-workflow-env.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-updater-workflow-env |
| Date (UTC) | 2026-12-12 |
| Framework base | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |

## Motivation and decision

The local Git tests extract a shell step from the Parent `Update submodules` workflow. GitHub Actions starts those steps with the workflow-level environment. Supply that environment in the resolver and checkout tests as well, retaining the local fixtures for repository paths, mock responses and output files. This lets the tests exercise shared workflow constants from their declared source.

## Acceptance and evidence

All 13 tests in `modsecurity_connector_tests.test_update_submodules_local_git` passed against Parent `dae4edfa28b4be2e722bfc56b7a016df58c4ef53` and against the local Parent proposal with shared constants. The invalid remote-ref, non-descendant and publisher-identity controls ran in both executions. `git diff --check` passed.

The change affects the Framework test harness. The fixture overrides continue to use local Git inputs, and the publisher tests use read-only stubs. The local runs provide no production host evidence. Framework CI and exact-head Sonar are evaluated on the pull request.
