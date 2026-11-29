# Apache H1 selection contract

**Language:** English | [Deutsch](20261129-apache-h1-selection.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | `20261129-apache-h1-selection` |
| UTC date | 2026-11-29 |
| Framework base revision | `e90637851d5bc8a93f37dd914ea0d25bac2f0857` |
| Issue or pull request | Apache host acceptance, Framework PR #209 |

## Motivation and problem statement

The native Apache H1 entrypoint selected the broad catalog, including H2 and cases without an H1 driver. Its actual host evidence therefore could not establish a complete selection result.

## Affected components and security boundaries

Framework catalog selection, lifecycle entrypoint and evidence identity. Evidence remains subject to the existing native, event, provenance and First Byte validators.

## Acceptance criteria

The fixed 21-case `apache_h1_v1` selection covers existing H1 request/header cases and progressive P4 core aliases, including Off/Safe/Strict and First Byte. The real native Apache capability manifest selects all 21 without claiming full response buffering. HTTP/1 and profile identity are explicit and verified across canonical artifacts. Missing evidence remains `NOT_EXECUTED`.

## Alternatives considered

Arbitrary environment case lists and post-run plan reduction lack a stable acceptance contract. The versioned profile defines a reviewable fixed scope before execution.

## Implementation decision

The Apache lifecycle make target sets the named profile. Select/init require Apache full lifecycle over HTTP/1. Fresh selection comparison rejects edited case sets. Plan, manifest, inventory and result retain the profile; finalization and readback reject mismatched identity. Generic selection keeps the complete catalog.

Three generic buffered P4 claims are outside the named profile. Their original late host fixtures still feed progressive Safe/Strict aliases and their source artifacts remain retained. Only successful diagnostic records are omitted from canonical promotion after normalization and alias derivation. Invalid, failed or blocked diagnostics and source failures retain their failure precedence. Named summary flags derive from validated progressive aliases. The named eight-case core gate replaces buffered rule observation with the stricter native Strict abort/EOS requirement; it retains Safe, First Byte and balanced lifecycle checks. Generic catalog prerequisites are unchanged.

## Changed files and tests

Catalog selector, lifecycle runner/make target, three artifact schemas, paired testing/variable docs and focused profile tests. Tests cover wrong connector/protocol/stage, omitted obligations, changed profile, init/finalize mismatch and missing First Byte evidence.

## Commands and results

| Command | Exit code | Concise result |
| --- | --- | --- |
| Focused profile tests | 0 | Ten positive and negative tests passed |
| Revised real-capability profile and core tests | 0 | 19 tests passed; actual Apache capabilities select 21/21, buffer claim absent |
| Profile, existing no-CRS and core-completion unit tests | 0 | 109 tests passed on frozen revised source |
| Protocol/NGINX selection and catalog maintainability regressions | 0 | 21 tests passed |
| Catalog, EN/DE docs, Change Record, shell syntax and diff checks | 0 | All passed; 504 language pairs checked |

## Security impact

Evidence selection is fixed and validated before execution. No security remediation was performed; existing PASS validators remain applicable.

## Documentation and runtime evidence

Testing and variable documentation updated in English/German. Native runtime evidence is collected by the coordinating Apache task on the integrated commit.

## Checks not run

Hosted CI and Cloud analysis await the batched PR update. Local Sonar checks are suspended by user instruction.

The optional Parent gate test `test_strict_phase4_targets_invoke_parent_identity_checks` fails because the pinned external Parent lacks `RUN_PARENT_FULL_LIFECYCLE_EVIDENCE_CHECK`; the same failure was reproduced on the unchanged Framework base. It is excluded from the scoped green rerun. An initial source-inspection test was affected by editing while its module was loaded; its frozen rerun and the full frozen suite passed.

## Limitations and residual risk

The profile proves its named H1 scope only. H2 and broader catalog cases require their own execution and evidence. The initial 24-row design incorrectly included three buffered-only obligations; real-capability preflight exposed this before delivery. The revised selection and diagnostic projection preserve the progressive product contract without changing capability declarations.

## Final diff and review status

The isolated diff and whitespace were reviewed. Independent mutation checks rejected profile removal/downgrade, trimmed or duplicated case sets, and changed selection states. The Parent gitlink and MRTS are outside this change.
