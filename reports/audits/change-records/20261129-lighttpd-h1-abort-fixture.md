# Lighttpd H1 abort fixture

[Deutsch](20261129-lighttpd-h1-abort-fixture.de.md)

## Identity

| Change ID | 20261129-lighttpd-h1-abort-fixture |

Framework; local uncommitted candidate based on e69e60b3.

## Motivation and problem statement

The extracted native Lighttpd C17 fixture lacked the exported H1 abort seam and expected Strict to continue.

## Affected components and security boundaries

Framework fixture, native extraction recipe and regression tests. External dependency: changed Parent Lighttpd abort helper. Parent gitlink unchanged; MRTS read-only.

## Acceptance criteria

Compile exact productive definitions and exercise Strict success, native Reject and abort/ack failure without selecting a second status.

## Alternatives considered

Keeping the old unsupported expectation would hide the new host behavior; weakening compiler warnings was rejected.

## Implementation decision

Extract the shared committed-response abort function; inject the host-only seam and check its invocation and return handling. Faults 11 and 15 reach the post-decision ack/abort seam after successful native finalization; early native failure must not consume these injections.

## Changed files and tests

lighttpd_i10_native.c, test_lighttpd_i10_adapter_errors.py, native-cfamily-recipes.py.

## Commands and results

Focused `python -P -m unittest -v modsecurity_connector_tests.test_lighttpd_i10_adapter_errors`: all 11 tests passed in 48.461 seconds against the changed Parent candidate, including abort/ack failure injection, native Reject, reentry and mutation assertions. Evidence: external task-root `i10-full-final.log`.

`make check-bilingual-docs check-doc-links check-change-records PYTHON=<Framework environment>/bin/python PYTHON_ENV_AUTO=0`: passed. `git diff --check`: passed.

## Security impact

Failures remain terminal; native Reject cannot use Safe rule downgrade. Fixture assertions prove callback behavior, not a real socket abort.

## Documentation and runtime evidence

This paired record documents the test integration. Connector-owned runtime evidence remains external.

## Checks not run

Canonical Strict lifecycle host run and full Framework CI were not run by this fixture task. Sonar omitted under explicit current user instruction.

## Limitations and residual risk

Canonical Strict runner extension remains separately owned. No connector capability promotion follows from a fixture PASS.

## Final diff and review status

Final fixture/recipe/test diff reviewed; local changes only, with no commit, push, PR or merge. Parent gitlink unchanged; MRTS unchanged.



The current delivery candidate also extracts `sidecar_recv_some_or_eof` and sets `has_content_length=1` in CL-based I10 Sidecar fixtures. This preserves the intended one-byte CL exchange while the newly supported close-delimited path has separate component coverage; productive definitions are still extracted unchanged.

Current validation on the new base: I10 11/11 passed in 36.087 seconds (`framework-i10.log`); extracted productive functions remain compiled as C17 with `-Wall -Wextra -Werror`.
