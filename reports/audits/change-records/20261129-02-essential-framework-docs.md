# Change record for essential Framework documentation

**Language:** English | [Deutsch](20261129-02-essential-framework-docs.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-02-essential-framework-docs |
| UTC date | 2026-11-29 |
| Framework base revision | `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` |
| Issue or pull request | Framework documentation cleanup |

## Motivation and problem statement

Current test and evidence instructions shared their longest guide with dated
migration, CI and delivery reports. The documentation index did not link
directly to that test suite guide.

## Affected components and security boundaries

The Framework documentation index, test suite guide and evidence guide change
in both languages. Input admission, pinned source ownership, guarded test
invocation and protected host evidence remain documented.

## Acceptance criteria

Both language versions explain current test selection, invocation, integration
and evidence boundaries. Earlier records remain reachable by revision or
Change Record links. Native documentation checks pass.

## Alternatives considered

A separate copy of the old guide would duplicate the published history. The
published base revision already preserves its contents.

## Implementation decision

Organize the index by task. Keep current commands and contracts in the test
suite guide and link its historical details to the immutable revision. Refer
to existing Change Records for the two retained-build NGINX diagnostics.

## Changed files and tests

- `docs/README.md` and `docs/README.de.md`
- `docs/connector-test-suite.md` and `docs/connector-test-suite.de.md`
- `docs/testing-and-evidence.md` and `docs/testing-and-evidence.de.md`
- This Change Record pair

Existing test definitions, fixtures and generated outputs retain their
existing contents.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | ---: | --- | --- |
| `make check-documentation` | 0 | Relative links, bilingual and variable coverage, path references and record format checked | Local Framework worktree |
| `make check-no-crs-doc-consistency` | 0 | Canonical No-CRS catalog check covered 166 cases | Local Framework worktree |
| `git diff --check` | 0 | Whitespace check passed for the guide edits | Local Framework worktree |

## Security impact

This editorial change preserves the executable controls and reference
documentation for private inputs, output roots and protected host checks.

## Documentation and runtime evidence

The three English and German guide pairs and this record cover the editorial
scope. No new runtime or lifecycle evidence was collected.

## Checks not run

Host execution and report regeneration were outside the scope of the guide
edits. The historical diagnostic evidence remains in its original records.

## Limitations and residual risk

Historical statements continue to apply to their recorded revisions. The
Framework currently has no `examples/` tree or `pr-*` guides in `docs/`.

## Final diff and review status

The diff is limited to Framework documentation and this record. Historical
report contents are retained by reference. The Framework pull request records
publication and CI evidence.
