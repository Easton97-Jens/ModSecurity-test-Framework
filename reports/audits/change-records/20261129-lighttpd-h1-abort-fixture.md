# Lighttpd H1 abort fixture

[Deutsch](20261129-lighttpd-h1-abort-fixture.de.md)

## Identity

| Change ID | 20261129-lighttpd-h1-abort-fixture |

Framework delivery branch `codex/lighttpd-h1-framing-strict-20261129`, rebased onto `ed2de63098effb27933506a043cc7c55b7620568`.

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

Pre-publication review snapshot: the fixture/recipe/test candidate is locally committed and rebased onto trusted Framework master `ed2de63098effb27933506a043cc7c55b7620568`; the integration follow-up is locally validated. Publication, current PR checks and merge are not established by this record. Parent gitlink and MRTS are unchanged.



The current delivery candidate also extracts `sidecar_recv_some_or_eof` and sets `has_content_length=1` in CL-based I10 Sidecar fixtures. This preserves the intended one-byte CL exchange while the newly supported close-delimited path has separate component coverage; productive definitions are still extracted unchanged.

Historical validation before the rebase: I10 11/11 passed in 36.087 seconds (`framework-i10.log`); extracted productive functions remain compiled as C17 with `-Wall -Wextra -Werror`.

The extracted reader also supports the additive productive `sidecar_receive_response_chunk` helper: it is included before the reader only when its exact definition exists. The fixed hosted input without this helper remains extracted unchanged; a call or prototype without the definition is rejected. The focused regression checks immutable Parent `ad4b6b62073a647a1d9497525224836b8f06affa` and the selected refactored productive source.

Latest I10 validation: 13/13 passed in 56.114 seconds. The selected Product source is always checked; only the separate historical hosted-input comparison may skip when its Git object is absent in a shallow checkout. Both source revisions were available and checked locally.
