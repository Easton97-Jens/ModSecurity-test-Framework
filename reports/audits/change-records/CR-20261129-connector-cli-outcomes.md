# Record required skips and Go setup failures in the Connector CLI

**Language** | [Deutsch](CR-20261129-connector-cli-outcomes.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261129-connector-cli-outcomes |
| UTC date | 2026-11-29 |
| Framework base revision | `314dc0099cb1bffc550a7aff320b9e2a96d88a8b` |

## Motivation and problem statement

A skipped required test could leave the public Connector CLI with exit status 0 when the caller omitted `--strict-skips`. The terminal receipt already showed `blocked`. The exit code also needs to describe an incomplete standard selection. An exception during Python discovery could end the child before it emitted a setup receipt. A Go dependency build failure before the test starts was reported as an ordinary failed test.

## Affected components and security boundaries

The change affects the inventory CLI and its test and archive metadata. Source-digest, offline process, and path admission checks remain in force.

## Acceptance criteria

A skipped required case makes a standard CLI run fail, including when explicitly selected by its core execution ID. The terminal receipt retains the observed skip and records that the test method did not start. When Go reports a dependency build failure before any test event, the receipt records `setup_failed`, an empty leaf list and the failed imports.

## Alternatives considered

The Make targets already pass `--strict-skips`. Enforcing this policy in the public CLI also covers callers that select a checkout directly.

## Implementation decision

Enable strict skip validation for standard CLI selections. On-demand callers can opt into the same validation with `--strict-skips`. Their existing optional-skip behavior is preserved. Go setup is identified from structured build events. Python discovery exceptions emit an empty, unstarted receipt and retain their traceback. Both preserve their nonzero result.

## Changed files and tests

The inventory engine applies strict skip handling at the CLI boundary. One guarded regression covers four named scenarios with a deterministic skipped child receipt. It is available as the on-demand execution `offline.inventory.standard-cli-required-skip`. Supplemental execution-result tests also check eight Go fixtures, including build failures, test failures and malformed output. The existing Lighttpd chunked decoder fixture uses its exact Framework source-map entry and loads its generated module from the private test directory. The same framing assertions still run. The standard selection stays at 100 expanded cases.

## Commands and results

| Command | Exit code | Result |
| --- | --- | --- |
| Connector CLI with `--on-demand --strict-skips --execution offline.inventory.standard-cli-required-skip` | 0 | One method started and all four expected subcase IDs were observed, with zero skipped subcases |
| Supplemental execution-result module | 0 | Six methods passed, including eight Go receipt scenarios and four Python discovery or signal scenarios |
| Explicit Lighttpd decoder and outside-root selectors | 0 | Three methods started and passed with zero skips |
| Inventory binding refresh and archive generation with their subsequent `--check` runs | 0 | Existing bindings were refreshed and the specialist archive matched its sources |

## Security impact

This change makes a required skip visible at the caller boundary without adding process or network permissions.

## Documentation and runtime evidence

This record documents the CLI contract in English and German. It records fixture-level validation. Connector host evidence remains tied to each native run and its revision pair.

## Checks not run

The complete connector host matrix is outside the regression check.

## Limitations and residual risk

A specialist skip can still produce a blocked receipt with a successful CLI exit when the caller explicitly uses `--on-demand` without `--strict-skips`.

## Final diff and review status

Review the CLI and its two regression modules together with the two derived inventory files. The new specialist entry adds four expanded cases and consumes no standard capacity.
