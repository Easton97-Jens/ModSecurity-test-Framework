# Record individual inventory scenario IDs

**Language** | [Deutsch](CR-20261202-inventory-scenario-ids.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261202-inventory-scenario-ids |
| UTC date | 2026-12-02 |
| Framework base revision | `89d437bafc653e361db1ad3752470a4e7d9be518` |

## Motivation and problem statement

Ten Connector test methods exercise 25 scenarios. Their execution receipts previously omitted the individual IDs. Six methods cover 17 existing HAProxy ACK scenarios. Four methods cover paired Go updater modes, NGINX evidence publication modes, receipt symlink positions and Traefik peer identities.

Six lighttpd null and Safe checks also need the current response-finalization helper at compilation. The previous fixture stopped before running its native assertions.

## Affected components and security boundaries

The change touches test accounting, source bindings and the derived selection archive. Existing launcher, offline, path and source-digest guards still apply.

## Acceptance criteria

Each receipt reports the existing case IDs in inventory order. The runner must enforce the expected counts and IDs. The standard selection still expands to 100 cases.

## Alternatives considered

Counting whole methods leaves independent scenarios indistinguishable. Adding a runner-specific format would duplicate the existing `inventory_case_id` contract.

## Implementation decision

The existing assertions run under Python `subTest` scopes carrying the existing case IDs. The Traefik UID/GID entries follow the test’s original GID-first execution order. Fixture inputs, operations and assertions retain their existing contract.

## Changed files and tests

The five test sources cover HAProxy ACK, Go updating, NGINX evidence publication, receipt input and Traefik peers. The inventory declares the actual subcase counts. The native generators refresh source hashes and the specialist selection archive. The binding update also follows the separately merged development requirements change.

The lighttpd fixture uses the current abort-helper signature and fails on an unexpected call within these null and Safe inputs. The existing native assertions and compiler flags remain in force.

## Commands and results

Run the standard and on-demand Connector selectors with strict skip handling, the inventory and archive checks, and both documentation checks. The Traefik peer test needs the existing isolated host identity context.

## Security impact

The runner can attribute each scenario to its registered case while keeping the existing isolation checks.

## Documentation and runtime evidence

This record covers fixture-level and native identity-test accounting. Host lifecycle evidence retains its own source and runner binding.

## Checks not run

The full host qualification matrix has a separate execution and evidence contract.

## Limitations and residual risk

Individual scenario accounting applies to the methods named in this change. The release acceptance requires the corresponding host and protocol evidence.

## Final diff and review status

Review the five test sources, the schema-5 inventory, the generated archive and both language records together.
