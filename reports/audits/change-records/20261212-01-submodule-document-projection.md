# Change record

**Language:** English | [Deutsch](20261212-01-submodule-document-projection.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261212-01-submodule-document-projection |
| UTC date | 2026-12-12 |
| Framework base revision | `791b980f3a8c2296565fdfc0c78d8da141be493a` |
| Issue or pull request | Framework submodule-updater projection follow-up. |

## Motivation and problem statement

The candidate Framework renderer changes the Apache configuration references
and configuration inventory while the Parent still records the previous
renderer output. The official submodule updater must validate and publish
these three generated files together with the Framework pin. Checking only
the unchanged Parent files rejects the transition as stale.

## Affected components and security boundaries

The change affects `connector_suite/connector.mk`, the configuration-reference
checker and their regression tests. Candidate rendering stays inside the
unprivileged, tokenless updater namespace. A separate trusted Parent helper
seals the completed projection and copies checked document bytes in the
publisher; it imports no Framework candidate code.

## Acceptance criteria

Projection requires the explicit `/source` and `/external/submodule-docs`
namespace context. Exactly the Apache EN/DE references and inventory JSON
may come from the projection. Their bytes must match the candidate renderer
and pass the existing structure, German prose and language-parity checks.
The other eighteen generated outputs remain checked against Parent source.
Ordinary checks retain their normal source contract. Invalid paths, file
types, sizes or content must fail admission.

## Alternatives considered

A standalone generated-document update fails the old pinned renderer's byte
check; a gitlink-only update fails the new renderer's check. Skipping those
checks would remove the source-backed contract. An explicit external
projection allows the joint transition while preserving source integrity.

## Implementation decision

The make target selects projection only in the exact updater namespace and
rejects an anomalous validator context. The checker reads the three fixed
files as bounded UTF8/JSON data, rejects links and executable files, and
retains exact renderer comparison and document checks. Other generated files
continue to use Parent source. The Parent preparation must merge before
this Framework change because the new tests require its generator API and
artifact helper.

## Changed files and tests

- `connector_suite/connector.mk`
- `connector_suite/modsecurity_connector_ci/checks/documentation/check-connector-config-reference.py`
- `connector_suite/modsecurity_connector_tests/test_connector_config_reference.py`
- `connector_suite/modsecurity_connector_tests/test_parent_config_projection.py`
- `connector_suite/modsecurity_connector_tests/test_submodule_document_projection.py`
- `connector_suite/modsecurity_connector_tests/test_update_submodules_local_git.py`
- This Change Record and its German companion

Coverage includes namespace binding, the closed file set, exact and malformed
bytes, structural and language checks, unchanged source, manifest identities,
links, executable modes, size limits and replacement after data admission.
The added workflow guard test requires the three document changes to retain
Git mode `100644` and rejects added or unregistered paths.

## Commands and results

The main agent executed these tests with explicit Parent/Framework bindings,
the selected Python and external test roots.

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `python -m unittest -v modsecurity_connector_tests.test_connector_config_reference` | 0 | PASS, including six projection tests | `chat05-continuation-20261211/updater-projection-tests/framework-checker-tests-01.log` |
| `python -m unittest -v modsecurity_connector_tests.test_parent_config_projection` | 0 | Nine generator projection tests PASS | `chat05-continuation-20261211/updater-projection-tests/test_parent_config_projection-02.log` |
| `python -m unittest -v modsecurity_connector_tests.test_submodule_document_projection` | 0 | Fourteen artifact tests PASS | `chat05-continuation-20261211/updater-projection-tests/test_submodule_document_projection-02.log` |
| `python -m unittest -v modsecurity_connector_tests.test_update_submodules_local_git` | 0 | Thirteen existing updater tests PASS | `chat05-continuation-20261211/updater-projection-tests/updater-local-git-tests-01.log` |
| `python -m unittest -v modsecurity_connector_tests.test_update_submodules_local_git.SubmodulePublisherIdentityTests.test_document_projection_paths_remain_bounded_regular_modifications` | 0 | Added path/mode guard PASS after restricting document modes | `chat05-continuation-20261211/updater-projection-tests/updater-path-guard-test-02.log` |

## Security impact

This change preserves the tokenless candidate and data-only publisher
boundary. A read-only security review found no validated defect. It does
not claim a connector security remediation. The real namespace and artifact
handoff remain required evidence for the updater transition.

## Documentation and runtime evidence

The EN/DE Change Record describes the same contract and test evidence.
No connector runtime or complete HAProxy campaign evidence was collected for
this projection change.

## Checks not run

The official GitHub namespace validation, artifact handoff and resulting pin
PR have not run with the projection support. They require the Parent
preparation and this Framework change to be integrated first. PR CI,
SonarQubeCloud quality gate with zero new issues, and normal document checks
on the final pin PR remain pending.

## Limitations and residual risk

Local tests qualify the checked fixtures and data contracts. They do not
prove the GitHub-hosted namespace, artifact permissions or final staged pin
and document tree. Only three registered outputs may change through this
transition; another renderer output change must fail the retained checks.

## Final diff and review status

The main agent reviewed the implementation and obtained a read-only security
review. Documentation, whitespace and Secrets checks passed locally. PR gates and
master integration remain pending.
