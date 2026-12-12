# Change record: CR-20261212-apache-phase4-generator-compat

**Language:** English | [Deutsch](CR-20261212-apache-phase4-generator-compat.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-apache-phase4-generator-compat |
| UTC date | 2026-12-12; validation in progress |
| Framework base revision | `fce679af0f968067d039a8a519848a27289d8415` |
| Issue or pull request | Follow-up to merged [PR #256](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/256); follow-up PR pending |

## Motivation and problem statement

The configuration-reference generator described the new Apache Phase-4 output path unconditionally. The external Parent submodule-update workflow `48960087250` consequently rejected three generated references on the existing Parent master as stale, preventing the required dependency-first integration. The generator must describe the implementation in the selected Parent source checkout.

## Affected components and security boundaries

Framework-owned files are `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`, `connector_suite/modsecurity_connector_tests/test_connector_config_reference.py`, and this English/German record pair. The boundary is source-derived documentation: recognized source must select the corresponding description, and unknown source must be rejected. Parent and MRTS changes are outside this Framework commit.

## Acceptance criteria

The original generator check must pass for both the existing external Parent master and the Apache product candidate, preserving their respective generated references. Tests must cover English/German descriptions, alternating source roots without shared-state mutation, and rejection of unknown, partial, duplicated, or reordered output paths. Full Framework checks, PR CI, Secrets review, and a completed SonarQube Cloud analysis with zero new PR issues and a green Quality Gate must pass before integration.

## Alternatives considered

Updating Parent generated references before its implementation changes would describe behavior absent from that source. Relaxing the generation check would remove the dependency validation. Selecting the description from the complete recognized source tail preserves the validation and supports both integration stages.

## Implementation decision

The generator removes C comments while preserving literals, recognizes one Apache output-filter function, and compares its complete prepare-to-finish tail with the old and new supported forms. The new form requires both the empty-brigade guard and the precommit completion branch in their expected order. Unknown forms raise an error. Each extraction overrides only its local option fields, preserving global metadata and both German translations.

## Changed files and tests

The generator adds source selection and restores the legacy German translation. Tests exercise both descriptions in both languages across alternating roots and reject malformed paths, including comment-only branches and duplicated filters.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `python -m unittest modsecurity_connector_tests.test_connector_config_reference -v` with explicit source context and `ON_DEMAND_TESTS=1` | 0 | All 12 tests passed | `apache-closeout-20261211` |
| External Parent master `make check-connector-config-reference` using this Framework worktree | 0 | All 21 generated files current; configuration-reference checks passed | `apache-closeout-20261211` |
| External Parent product candidate `make check-connector-config-reference` using this Framework worktree | 0 | All 21 generated files current; configuration-reference checks passed | `apache-closeout-20261211` |
| `make check-documentation` | 0 | Documentation checks passed | `apache-closeout-20261211` |
| Full Framework `make quick-check`, first bare-Python attempt | 2 | Environment lacked PyYAML; no complete suite pass | `apache-closeout-20261211` |
| Full Framework `make quick-check`, retry | 2 | 23 CRS provenance tests ran; two unchanged 15-second subprocess timeouts in `test_rejects_nonempty_gitmodules_forms` during concurrent native Apache configuration-load work | `apache-closeout-20261211` |

## Security impact

This change preserves rejection of unsupported source shapes and does not change connector execution or acceptance criteria. No security remediation is claimed. Negative tests cover false selection through comments, partial changes, and reordered output.

## Documentation and runtime evidence

This record has a matching German companion. The generator selects the existing English/German reference text appropriate to the selected source. No runtime evidence was collected for this isolated Framework follow-up; generator and unit results prove their respective layers only.

## Checks not run

Validation remains incomplete. The full Framework `make quick-check` retry ended with exit code 2 after 23 CRS provenance tests, with two unchanged 15-second subprocess timeouts in `test_rejects_nonempty_gitmodules_forms` while native Apache configuration-load work ran concurrently. The test and timeout remain unchanged. The coordinator must repeat the complete suite when host load settles. Follow-up PR CI, SonarQube Cloud analysis, and final Secrets/diff review also remain pending; these checks must pass before integration.

## Limitations and residual risk

The recognized source tails are intentionally closed. Future output-filter changes require updating this documentation contract and its regression coverage. Host acceptance and integrated-master verification belong to the coordinating Apache closeout and remain separate requirements.

## Final diff and review status

The implementation diff and targeted results have been reviewed by the coordinator. This new record pair awaits the main-agent Secrets scan before rereading, final diff review, commit, and PR delivery. This record claims no completed follow-up integration or Cloud Quality Gate.
