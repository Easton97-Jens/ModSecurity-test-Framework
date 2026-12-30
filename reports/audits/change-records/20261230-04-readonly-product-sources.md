# Change record

**Language:** English | [Deutsch](20261230-04-readonly-product-sources.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261230-04-readonly-product-sources |
| UTC date | 2026-12-30 |
| Framework base revision | `421221daff5987e164bb1a748e7fd9ff01e68c10` |
| Issue or pull request | Functional follow-up to updater run `52703584694`; delivery is owned by the integrator. |

## Motivation and problem statement

The updater reached isolated product-source admission but could not read the
borrowed Git checkout under the validator UID. Sanitized Git environments
removed the inherited repository exception; source-file ownership also assumed
root or the current UID. The selected kernel-readonly checkout needs explicit
compatibility without changing source identity or writable-checkout behavior.

## Affected components and security boundaries

Framework owns `modsecurity_test_framework/connector_integration.py`,
`modsecurity_test_framework/product_contracts.py` and
`tests/connector_adapter/test_readonly_product_sources.py`.
Parent sources, gitlinks, pins and MRTS are outside this Framework change.

## Acceptance criteria

The two positive borrowed-readonly cases must pass, while writable foreign
checkouts and a mismatched file owner remain rejected. Preserve existing file
mode, single-link, no-follow, size, before/after identity and complete snapshot
checks. Keep default cases and selectors unchanged; the four new tests are
explicit specialists.

## Alternatives considered

Restoring inherited global Git settings would not cover the separately
sanitized native-tree path. Accepting any foreign owner would misdescribe the
selected checkout. The implementation uses the existing exact-root and
kernel-readonly context instead.

## Implementation decision

A borrowed checkout requires the actual `ST_RDONLY` filesystem flag. Its exact
root receives a command-local `safe.directory` option in both ordinary Git
calls and native tree authentication. Same-owner operation and the native
object/byte-identity checks remain unchanged.

The file reader additionally accepts a foreign UID only when the file is on a
kernel-readonly filesystem and its UID equals the selected readonly checkout
owner. Existing root/current-UID allowances, mode checks and source snapshots
remain intact.

The ownership query consumes the already admitted directory descriptor. Git
and source readers validate and open their selected roots before that query;
the helper performs no additional path selection or opening.

The fixture follows the existing `ON_DEMAND_TESTS`/`load_tests` selection
convention. Explicit execution requires root in a private mount namespace;
missing prerequisites raise `PermissionError` with `BLOCKED`. An unselected
suite or blocked context is not execution evidence. The current fixture
SHA-256 is `6d886ecf5a2094f5d83c6433ade40dd580956d0810f103d5fe488a8f592baf59`.

## Changed files and tests

The three Framework source/test files above and this companion record pair
form the functional change. The four regressions cover native Git/tree
identity, readonly file ownership and the two retained rejection conditions.
Cleanup unmounts the fixture before removing its temporary directory.

The official source-binding authors update the Legacy integration digest,
the two Rust Framework-source digests and the derived Legacy-inventory digest.
The archive author adds four definitions and one source:
9,842 definitions / 743 sources, preserving all previous entries. Default
case membership, selectors, source indices and product-source paths are unchanged.

## Commands and results

Evidence belongs to the current `finish-nine-profiles-20261230` task.

| Command or procedure | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Private kernel-mount namespace regression, RED | 1 | Two positive errors; both negative cases PASS. | Root regression receipt |
| Same four-case namespace regression, GREEN | 0 | All four PASS with actual readonly mounts. | Root regression receipt |
| Existing focused unit selection | 0 | 22 existing tests PASS. | Root unit receipt |
| Complete integration/admission module selection | 1 | 54 PASS; recorded-pair test errors before execution because CONNECTOR_REVISION was not supplied. | Current task test output |
| Ruff over the three changed source/test files | 0 | Three files PASS. | Root lint receipt |
| Final descriptor-bound mount and context guards | 0 | 20 PASS: four kernel-mount regressions and 16 existing guards. | Current task execution |
| Canonical Rust binding and archive checks | 0 | Both match their current source inputs. | Current task author checks |
| make check-documentation | 0 | All five documentation components PASS. | Current task documentation check |

## Security impact

This is functional compatibility work for borrowed readonly sources. Existing
owner, mode, native identity and snapshot checks remain active. No connector
security assessment or broader remediation is claimed.

## Documentation and runtime evidence

This English/German record pair describes the same change and limitations.
Kernel mount/file/Git observations are source-admission evidence; no connector
host, native transaction, protocol or lifecycle acceptance was collected.

## Checks not run

Hosted CI and updater replay remain `NOT_RUN` at this snapshot. The recorded-pair
test has no behavioral result from the unconfigured invocation above. No
connector-host acceptance, coverage percentage or full-migration completion
is claimed.

## Limitations and residual risk

The first hosted lint run detected the additional Legacy integration binding;
its official author and the derived Rust binding were then refreshed. The
focused results cover the selected borrowed-readonly path. A hosted
updater replay must still confirm the complete integration. Prerequisite
failure remains `BLOCKED`, and a disabled specialist selection is not PASS.

## Final diff and review status

A bounded static review checked the two Git paths, file/snapshot preservation,
direct callers and unittest cleanup. The earlier discovery concern is addressed
by the current specialist gate. The source and generated-field comparison
retains all existing selection contracts. No hosted CI or merge result is
claimed here.
