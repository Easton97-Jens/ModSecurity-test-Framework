# Simplify the HAProxy HTX H1 mode proof helpers

**Language:** English | [Deutsch](20261202-15-haproxy-htx-helper-quality.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-15-haproxy-htx-helper-quality |
| UTC date | 2026-12-02 |
| Framework base revision | `74b440e2` |
| Issue or pull request | Framework PR #220 |

## Motivation and problem statement

The current Cloud analysis reports repeated literals, complex functions, ambiguous loop closures and regex style findings in the opt-in H1 P4 helper. A green Quality Gate still leaves these open issues visible.

## Affected components and security boundaries

The Framework-owned HTX helper retains its closed five-case fixture and all original evidence checks. Parent source, its gitlink and MRTS are outside this change. Refactoring does not promote canonical lifecycle support or create host evidence.

## Acceptance criteria

The helper has named MIME and artifact constants, bounded proof steps, case-bound upstream and first-byte factories, and equivalent ASCII regexes. Existing proof rejection tests and independent factory identity regressions pass. Generated source bindings remain consistent and active selection remains 80 executions / 100 cases.

## Alternatives considered

Suppressing rules or relaxing proof checks would leave the quality or evidence problem unresolved. The existing logic is retained in smaller functions.

## Implementation decision

Extract observation, client, followup, cleanup and native-decision checks without changing their order or predicates. Keep one immutable run context and execute the same five cases through a per-case helper. Build upstream and first-byte callbacks in factories so each invocation captures its own case identity. Replace four literal spaces with an exact repetition and preserve ASCII-only start-time digits with `re.ASCII`.

## Changed files and tests

The HTX helper, focused helper tests, generated inventory/archive records and this paired Change Record change. Two new socket-free tests construct multiple factories before use, check their original request/case paths and verify each callback releases only its own upstream. The cleanup mutation set also rejects a non-ASCII digit.

## Commands and results

The final focused helper suite passed 37/37 tests in 35.762 seconds; the P4 selection passed 13/13. Inventory bindings, archive and contract catalog each passed `--check`. All 80 executions / 100 cases and non-binding fields of the active inventory remain unchanged; only one source SHA changes. The archive gains two additional optional definitions. Documentation checks passed after aligning the German headings with the template. Diffcheck passed.

## Security impact

All target, control, native decision, original artifact, effective configuration and cleanup checks remain required. No test, scanner, authentication, isolation or Quality Gate is weakened.

## Documentation and runtime evidence

This record has a German companion. Existing native receipts remain bound to their actual source revision; no new native host result is claimed here.

## Checks not run

No native host, full active suite, local Sonar analysis or current-head Cloud analysis is run in this isolated refactor task.

## Limitations and residual risk

Cloud issue closure requires analysis of the eventual published PR head. Native claims require new source binding and applicable host evidence.

## Final diff and review status

The extraction retains all 41 original `_p4_require` guards. Focused validation and self-review are complete. Independent integration review and Cloud analysis follow on the eventual PR head.
