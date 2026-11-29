# Supplemental discovery for HAProxy parser contracts

**Language** | [Deutsch](20261129-01-supplemental-discovery.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-01-supplemental-discovery |
| UTC date | 2026-11-29 |
| Framework base revision | `ee3ae6ed09b164c933c5c93546b0c06954da444a` |

## Motivation and problem statement

Moved source paths and a pytest fixture argument prevented the maintained Python runner from finding the HAProxy SPOP request-target contracts. The Ubuntu NGINX workflow assertion read schema-5 source indexes as paths.

## Affected components and security boundaries

The change affects test fixtures, the explicit supplemental module allowlist, and generated archive metadata. The connector offline executor, path checks, and inventory source digest checks retain their existing behavior.

## Acceptance criteria

Discover and execute all five HAProxy Python leaves. Observe each of the twelve native scenario IDs. Preserve the existing C harness invocation and validate the exact NGINX workflow source set.

## Alternatives considered

The existing unittest runner can supply a private temporary directory and record subtests. The test suite continues to use the existing Python dependency lock.

## Implementation decision

Resolve fixture sources through the connector source map. Compile in class setup, check the native case registry, and select each native scenario by ID in its own subtest. Preserve the standalone harness entry point. Resolve the schema-5 source indexes in the workflow test and account for the two required host-preflight sources.

The broker contract now checks the exact delegation and inspects an inert, SHA-256-bound copy of the terminal historical workflow at the pinned Parent revision. The request-body-none contract follows the existing engine helper through native P2 finalization and checks that the finished flag follows that call.

The extended NGINX TLS-H2 collector now records the received RST_STREAM trace for the actual transfer stream and connection. A libcurl stream-close diagnostic qualifies a server reset only with this independent received frame and matching error code, connection identity and lifetime. The controlled peer and follow-up checks still apply.

The Apache H2 collector resolves a detached libcurl completion from the original opening of the same stream. It uses the shared lifetime check for all three requests and retains the raw completion. Native Apache session, cleanup and response checks remain in the acceptance path.

## Changed files and tests

The HAProxy C fixtures and Python tests, the supplemental allowlist, and the NGINX exact-head workflow test changed. The native inventory binding refresh and archive generator recorded the resulting source changes.

The former free-function IDs map to the class-qualified leaves in the same modules.

- `test_production_parser_harness_executes_lossless_and_reject_paths` → `ProductionParserHarnessTest.test_production_parser_harness_executes_lossless_and_reject_paths`
- `test_spop_delayed_owner_lifetime_harness_is_asan_ubsan_clean` → `DelayedOwnerLifetimeTest.test_spop_delayed_owner_lifetime_harness_is_asan_ubsan_clean`

## Commands and results

| Command | Exit code | Result |
| --- | --- | --- |
| `rtk make check-active-inventory` with the explicit candidate | 0 | 100 standard and 2,600 on-demand expanded cases, archive validation passed |
| Connector CLI with `--keep-going --strict-skips` | 0 | Ten selected standard and eight selected on-demand executions passed |
| Supplemental Python CLI with the SPOP module | 0 | Five leaves reached and passed, including twelve individually observed native scenarios |
| Supplemental Python CLI with the SPOP binding module | 0 | All 26 leaves passed, including two individually observed ASan/UBSan lifetime scenarios |
| Initial Connector CLI run for both Ubuntu audit selectors | 2 | The NGINX assertion passed and the old broker assertion failed on the delegated layout. |
| Connector CLI with the existing broker on-demand selector | 0 | The delegated workflow and terminal Ubuntu runner assertion passed. |
| Framework Supplemental Python CLI | 0 | 57 leaves discovered and started, all passed. |
| Extended NGINX TLS-H2 acceptance on the isolated candidate | 0 | 12 of 12 cases passed. The baseline had eight passes and four reset witness failures. |
| Supplemental protocol receipt contract suite | 0 | 20 methods and 138 observed subtests passed, including missing or conflicting reset frame cases. |
| Apache H2 collector contract suite | 0 | 11 methods passed, including 12 mutations of detached-connection evidence or peer completion. |

## Security impact

The selected parser tests run locally with synthetic strings and no host traffic. The product and protected workflow sources retain their existing code.

## Documentation and runtime evidence

The paired record describes source, unit, and workflow contract results. The full profile-level host acceptance is tracked separately.

## Checks not run

The full extended suite, historical I12 qualification and the complete host matrix are outside these focused test results.

## Limitations and residual risk

The five HAProxy Python leaves represent four static contracts and twelve independent native cases. They are available by explicit supplemental selection.

## Final diff and review status

The Framework diff was reviewed for source and generated changes. The Parent gitlink retains its current revision.
