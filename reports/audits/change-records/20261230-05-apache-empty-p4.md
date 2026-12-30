# Change record

**Language:** English | [Deutsch](20261230-05-apache-empty-p4.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261230-05-apache-empty-p4 |
| UTC date | 2026-12-30 |
| Framework base revision | `d9ece1676ca8766dd72dc4cec9593259ff8a6095` |
| Issue or pull request | Apache functional migration continuation; separate Parent response change. |

## Motivation and problem statement

The native lane lacked an explicit empty-response GET that reaches response-body
EOS before headers commit. A HEAD request has different host commit semantics.
The new specialist retains the existing checks and observes this specific GET.

## Affected components and security boundaries

Framework owns `connector_native_tests/apache_native.py`, its lane tests and
generated source metadata. The separate Parent change owns Apache output-filter
behavior. No Parent gitlink, production pin or MRTS source changes here.

## Acceptance criteria

Preserve all 47 default lane checks. Explicit `--empty-p4-precommit` adds exactly
one GET and requires a real HTTP 403, zero inspected/seen bytes, EOS, three false
commit flags, one native transaction and one confirmed handled denial. Keep
the existing exact client/access/worker/cleanup and event-integrity checks.

## Alternatives considered

Reusing HEAD would not observe the selected precommit GET behavior. Treating a
rule match as a completed denial would omit the host/client outcome. An explicit
specialist provides both observations without changing the original catalogue.

## Implementation decision

The native parser alone exposes the flag. Materialization creates the selected
empty fixture and rule 992006; execution adds one request. Finalization checks
the actual response-body decision, handled action and client transaction join.
All original native tests and catalogue assertions remain in place.

## Changed files and tests

The native caller and its test module receive the preserved continuation.
Seven additional tests exercise selection, materialization, parser separation,
zero-byte precommit acceptance and rejection of altered phase/commit/action,
extra-transaction and client/access observations. Canonical metadata is updated
only through its existing authors. No automatic inventory case is added.

## Commands and results

| Command or check | Exit code | Result | Evidence |
| --- | --- | --- | --- |
| Selected new execution regression against the old caller | 1 | Assertion failure: 47 != 48; no setup/import failure. | `finish-nine-profiles-20261230/apache-current-red.log` |
| Native and catalogue unit modules | 0 | All 51 tests PASS: 23 native, 28 catalogue. | Current task execution |
| Ruff on both changed Python files | 0 | PASS. | Current task execution |

## Security impact

This is functional host-observation coverage. Existing limits, phase/action
checks, isolation and cleanup requirements stay active. No deeper connector
assessment or C finding is part of this change.

## Documentation and runtime evidence

This paired record describes the Framework layer. Source and unit results do
not establish an Apache host outcome. The matching Parent and Framework source
revisions, toolchain, SDK, host and actual run must be bound by the native lane.

## Checks not run

New current-pair Apache host execution, hosted CI and final metadata/documentation
checks are NOT_RUN at this source checkpoint. No coverage percentage or complete
profile acceptance is claimed.

## Limitations and residual risk

The real empty-response behavior still requires the separate Parent responsefix
and an actual native run. Original P3, other MPM/compiler and broader profile
criteria remain distinct. Historical host results retain their original scope.

## Final diff and review status

The port preserves the old catalogue and original test methods. The added unit
regression was observed failing before the caller change and passing afterward.
Final native validation and delivery remain in progress.
