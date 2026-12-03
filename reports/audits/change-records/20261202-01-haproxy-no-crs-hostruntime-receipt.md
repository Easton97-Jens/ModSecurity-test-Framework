# HAProxy receipts, bounded H1/H2 acceptance and retained observers

**Language:** English | [Deutsch](20261202-01-haproxy-no-crs-hostruntime-receipt.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-01-haproxy-no-crs-hostruntime-receipt |
| UTC date | 2026-12-03 |
| Framework base revision | `5e2dfc171db9b382b40ca764aff9ff19c7bcd256` |
| Issue or pull request | [Framework PR #220](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/220) |

## Motivation and problem statement

The No-CRS finalizer lacked observed Hostruntime receipts, while several HAProxy H1/H2 probes lacked original-artifact admission, explicit scope or retained revalidation. A client status, capability declaration or projected PASS cannot establish the host lifecycle or a native intervention. This record covers the final Framework PR, including its later source and validation follow-ups.

## Affected components and security boundaries

Framework-owned HAProxy SPOE/SPOP and native HTX harnesses; No-CRS collector, finalizer, schemas and writer admission; original H2 bundles; the combined SPOP/HTX H1 observer; catalog and generated source bindings. Parent product code, its Framework gitlink and MRTS are separate external boundaries. The forward merge preserves the master-owned B11 runtime reader and its Change Record.

## Acceptance criteria

Hostruntime admission requires the selected live host/configuration, native config check, owned ready listener, successful core case and cleanup of the same captured process identities. Receipts bind contained original artifacts, source revisions, run, mode and case; missing, modified, crossed or ambiguous evidence fails admission. Optional H1/H2 observations must retain their measured scope, original wire/event joins and independent controls. Canonical status and default selection cannot be promoted by these optional observations.

## Alternatives considered

Copying stage flags, aliasing CRS receipts or trusting projected summaries would bypass observation and source identity. Broad lifecycle aliases would overstate partial SPOP owner/HTX joins. The implementation therefore uses closed receipts, retained originals and explicit pending obligations. The PR updates one EN/DE Change Record instead of retaining a new report for each implementation slice.

## Implementation decision

- No-CRS Hostruntime receipts observe executable/PID/start-time, configuration loading/check, listener ownership/readiness, real core results and cleanup. Collector/finalizer transport reopens contained artifacts, validates hashes and identities, and checks the retained projection. The helper is imported only for receipt-bearing finalization, preserving catalog-only consumers.
- The selected HTX lowercase-header case binds the actual client request fingerprint to a distinct native transaction. P4 Safe exact reuse and the five opt-in HTX H1 P4 probes validate their own original client, upstream, follow-up, cleanup and native decision evidence. MIME controls select the intended MIME once; failed earlier fixtures remain failures in external evidence.
- H2 drivers produce closed original bundles with fixed revision selectors, source maps and run/case hashes. Extra Off, Reject, high-limit and MIME controls remain bounded optional routes. Reject requires an incomplete prefix, target reset and the native action actually emitted by the selected adapter; peer/follow-up integrity and chronology remain mandatory. A publication-start timestamp handles a writer-flush/client-DATA interleaving without relaxing the held-tail barrier.
- The named `on-demand-haproxy-spop-htx-h1` route runs five original observer cases: P1 deny, P2 deny, P3 deny, Safe and Off. It retains original leaves, receipts and build manifests, reopens them through collection/finalization and `validate --check all`, and keeps a conservative availability overlay. Safe/Off First Byte observations bind client prefix arrival before held upstream tail release. Off requires the complete entity and a legitimate same-connection follow-up.
- Strict/Reject have incomplete-response parser and socket-client prerequisites with `intervention_verified=false`; the five-case dispatcher does not invoke them. Mode-specific original terminal-action evidence, follow-up controls and receipts remain pending. The named observer remains `NOT_EXECUTED` with zero canonical PASS.
- Generated inventory/archive/catalog bindings reflect the final sources. Existing default selection remains 80 executions/100 cases. The SPOP cleanup self-test checks the Framework-owned preserved self-test while production checks use the B11 runtime include reader.

## Changed files and tests

Main implementation groups are `modsecurity_test_framework/{hostruntime_receipt,haproxy_h2_bundle,haproxy_spop_h1_admission}.py`; HAProxy harnesses including `combined_spop_htx/observer_h1.py`; No-CRS lifecycle collection/dispatch/finalization; closed H2 and observer schemas; the No-CRS catalog; paired observer documentation; generated source bindings/archive/catalog. Focused tests cover live process/socket observations, foreign or damaged receipts, original/retained joins, exact reuse, First Byte barriers, complete and incomplete H1 framing, native H2 actions and dispatch/admission boundaries. Synthetic/process/socket tests establish their specific contracts only.

## Commands and results

On Framework `d342fcf3bc7688608277dc016cff48b8a6272b32`, the Framework-owned interpreter executed the eleven-module H1/H2/B11/current-capture/self-test selection: **126/126 PASS**, exit 0. Exact `rtk bypass ... -m unittest ... -v` arguments and results are in external run `chat05-framework-master-forward-20261203/b11-focused-tests.json` and its log. Native inventory binding `--check`, archive `--check`, contract-catalog `--check`, `make check-documentation` and `git diff --check` all exited 0 on that source. Preservation checks retained the master execution/case/selector semantics at 80/100 and the incoming master-only sources.

The broader master-affected 244-test run retained 14 failures, five errors and two skips. Eleven Traefik failures passed with a short external `RUNNER_TEMP`; five I12 path errors reproduced with clean master source; three NGINX/Python failures reproduced with current Parent `7c498c19`. These failures are not reported as a full-suite PASS. For this documentation consolidation, `rtk bypass make check-documentation PYTHON="$PYTHON"` passed (376 EN/DE pairs), `rtk bypass make test-change-record-contract PYTHON="$PYTHON"` passed 4/4 tests, and `rtk bypass git diff --check` exited 0. Here `$PYTHON` denotes the selected Framework-owned interpreter; exact executed commands/results are retained in external run `chat05-framework-cr-consolidation-20261203`.

### Merge and Sonar follow-up on 2026-12-03

Merge Framework master `4113b27fe30121cd7adf7c14d560cddb5e5ed3b1`, preserving both HAProxy receipt handling and the incoming Apache/B11 checks. Resolve the inventory conflict by retaining the PR's additional receipt source binding and regenerating source digests and the specialist archive; the selection remains 80 executions/100 cases. Replace the redundant dictionary comprehension in `haproxy_spop_h1_admission.py` with `dict` over the same iterable for Sonar `python:S7500`.

With Framework Python 3.15.2, the six inventory-maintenance tests and eight H1 receipt-admission tests passed. Inventory/archive freshness, contract-catalog and Framework documentation checks passed. A broader local `make lint` stopped in three unchanged Git-provenance tests: the execution environment does not provide the required root-owned `/usr/bin/git` and could not clear a fixture's `core.worktree` configuration. This is not a full local lint PASS. RTK and local Sonar were omitted under the current explicit user waiver; hosted CI and SonarQube Cloud still require fresh results for the published commit. This follow-up adds no native runtime qualification.

### S7494 follow-up after the published analysis

Published head `d74fc4477550a8fab6006f34bced51e5a85f90f6` completed hosted CI with 13 successful and three skipped checks. SonarQube Cloud retained one new issue, `python:S7494`, on the `dict` constructor introduced for S7500. Replace that constructor with an explicit loop that evaluates each obligation once in the same order and preserves replacement of duplicate keys by the last measurement.

With Framework Python 3.15.2, all eight existing H1 receipt-admission tests passed. Canonical inventory and specialist archive `--check` both passed without regeneration. Structural review found only one guard and one unnested loop in the changed projection, below the cognitive-complexity limit of 15; this is not a local Sonar result. Fresh hosted CI and SonarQube Cloud results for the new commit remain mandatory before merging.

## Security impact

Containment, no-follow reads, bounded closed metadata, source/run/profile identity and writer gates are preserved. Records contain no config contents, request/response bodies, credentials or raw sensitive diagnostics. Cleanup uncertainty cannot become successful absence. Source-quality refactors preserve validation predicates; no product vulnerability remediation or native support follows solely from static checks.

## Documentation and runtime evidence

The EN/DE observer guide and this pair describe the same scope. Earlier source-bound host evidence remains external: No-CRS core allow/deny and the named observer round trip were measured on earlier pairs; the observer retained canonical `NOT_EXECUTED`/zero PASS. H2 attempt 2 on earlier Framework `27ca` observed four HTX extra cases PASS, then the outer host wrapper failed because its child PATH lacked `rtk`; SPOP extras and the aggregate bundle were not produced. Those original failures are preserved. No fresh native host qualification exists for the forward-merged source `d342fcf3` or this documentation update.

## Checks not run

This documentation consolidation runs no host build/runtime or full `test-active`; source files are unchanged. Fresh merged-pair H2/SPOP acceptance and full active-suite qualification remain open. Local Sonar scans/hooks are omitted under the user's explicit waiver. Published earlier PR heads have their own CI/Cloud evidence; CI and applicable Cloud gates with zero new OPEN/CONFIRMED issues must be checked anew for the eventual published head.

## Limitations and residual risk

Hostruntime receipts cover the No-CRS core allow/deny contract. Other connectors, CRS and broader lifecycle acceptance keep their own contracts. Host-buffered SPOP P2 sampling cannot fulfill generic incremental `h2_phase2_deny`. H2 bundles retain `catalog_promotion=not_performed`; the named H1 observer remains `test_only_observer`, `NOT_EXECUTED` and zero canonical PASS. Strict/Reject original action/receipt dispatch and historical fixture questions remain open. Earlier PASS observations cannot qualify new source pairs.

## Final diff and review status

The consolidation retains this single task-owned EN/DE pair and removes 22 redundant task-added pairs, preserving master-owned reports including B11. No implementation, generated artifact, Parent gitlink or MRTS file is changed by the consolidation. Prior independent source review found no new semantic blocker; final publication review, current-head CI/Cloud and integration verification remain required. No merge is claimed by this record.
