# HAProxy receipts, bounded H1/H2 acceptance and retained observers

**Language:** English | [Deutsch](20261202-01-haproxy-no-crs-hostruntime-receipt.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-01-haproxy-no-crs-hostruntime-receipt |
| UTC date | 2026-12-03 |
| Framework base revision | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |
| Issue or pull request | [Framework PR #220](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/220) |

## Motivation and problem statement

The No-CRS finalizer lacked observed Hostruntime receipts, while several HAProxy H1/H2 probes lacked original-artifact admission, explicit scope or retained revalidation. A client status, capability declaration or projected PASS cannot establish the host lifecycle or a native intervention. This record covers the final Framework PR, including its later source and validation follow-ups.

## Affected components and security boundaries

Framework-owned HAProxy SPOE/SPOP and native HTX harnesses; No-CRS collector, finalizer, schemas and writer admission; original H2 bundles; the combined SPOP/HTX H1 observer; catalog and generated source bindings. Parent product code, its Framework gitlink and MRTS are separate external boundaries. The forward merge preserves the master-owned B11 runtime reader and its Change Record.

## Acceptance criteria

Hostruntime admission requires the selected live host/configuration, native config check, owned ready listener, successful core case and cleanup of the same captured process identities. Receipts bind contained original artifacts, source revisions, run, mode and case; missing, modified, crossed or ambiguous evidence fails admission. Optional H1/H2 observations must retain their measured scope, original wire/event joins and independent controls. Canonical promotion is limited to the named H1 route after all eight obligations have been derived from a complete, reopened seven-case original receipt. Other optional observations preserve their own scope; the default selection remains unchanged.

## Alternatives considered

Copying stage flags, aliasing CRS receipts or trusting projected summaries would bypass observation and source identity. Broad lifecycle aliases would overstate partial SPOP owner/HTX joins. The implementation therefore uses closed receipts, retained originals and explicit pending obligations. The PR updates one EN/DE Change Record instead of retaining a new report for each implementation slice.

## Implementation decision

- No-CRS Hostruntime receipts observe executable/PID/start-time, configuration loading/check, listener ownership/readiness, real core results and cleanup. Collector/finalizer transport reopens contained artifacts, validates hashes and identities, and checks the retained projection. The helper is imported only for receipt-bearing finalization, preserving catalog-only consumers.
- The selected HTX lowercase-header case binds the actual client request fingerprint to a distinct native transaction. P4 Safe exact reuse and the five opt-in HTX H1 P4 probes validate their own original client, upstream, follow-up, cleanup and native decision evidence. MIME controls select the intended MIME once; failed earlier fixtures remain failures in external evidence.
- H2 drivers produce closed original bundles with fixed revision selectors, source maps and run/case hashes. Extra Off, Reject, high-limit and MIME controls remain bounded optional routes. Reject requires an incomplete prefix, target reset and the native action actually emitted by the selected adapter; peer/follow-up integrity and chronology remain mandatory. A publication-start timestamp handles a writer-flush/client-DATA interleaving without relaxing the held-tail barrier.
- The named `on-demand-haproxy-spop-htx-h1` route now dispatches seven original cases: P1 deny, P2 deny, P3 deny, Safe, Off, Strict and native body-limit Reject. The closed receipt maps to eight canonical obligations. Safe/Off First Byte evidence binds client prefix arrival before held upstream tail release. Strict/Reject require incomplete original responses, a unique native policy action, the same owner transaction and a fresh legitimate follow-up; contradictory limit fields or host actions fail validation. Socket-only observations retain `intervention_verified=false`.
- Admission preserves separate origins for native event fields, owner facts, host actions and client observations. The runner admits the original host receipt before canonical initialization, earns only three run-specific capabilities and extracts versions from hash-checked native artifacts. It then seals the manifest, collects and finalizes eight original-validated cases and reopens them through `validate --check all`. Old five-case or damaged receipts cannot promote canonical PASS. The Parent global manifest remains conservative. Clean Strict/Reject requires the external Parent MRC1 v3 product implementation and matching native builds; current native host qualification is still open.
- Additional H2 source cases cover a legitimate P2 POST and non-disruptive P4 Off sentinel 1100399; HTX P1 uses the header marker. The original eight scenarios and four extras remain available. Native sentinel evidence and both complete current-source H2 host runs remain required; source case registration does not supply their PASS.
- Generated inventory/archive/catalog bindings reflect the final sources. Existing default selection remains 80 executions/100 cases. The SPOP cleanup self-test checks the Framework-owned preserved self-test while production checks use the B11 runtime include reader.

## Changed files and tests

Main implementation groups are `modsecurity_test_framework/{hostruntime_receipt,haproxy_h2_bundle,haproxy_spop_h1_admission}.py`; HAProxy harnesses including `combined_spop_htx/observer_h1.py`; No-CRS lifecycle collection/dispatch/finalization; closed H2 and observer schemas; the No-CRS catalog; paired observer documentation; generated source bindings/archive/catalog. Focused tests cover live process/socket observations, foreign or damaged receipts, original/retained joins, exact reuse, First Byte barriers, complete and incomplete H1 framing, native H2 actions and dispatch/admission boundaries. Synthetic/process/socket tests establish their specific contracts only.

## Commands and results

On Framework `d342fcf3bc7688608277dc016cff48b8a6272b32`, the Framework-owned interpreter executed the eleven-module H1/H2/B11/current-capture/self-test selection: **126/126 PASS**, exit 0. Exact `rtk bypass ... -m unittest ... -v` arguments and results are in external run `chat05-framework-master-forward-20261203/b11-focused-tests.json` and its log. Native inventory binding `--check`, archive `--check`, contract-catalog `--check`, `make check-documentation` and `git diff --check` all exited 0 on that source. Preservation checks retained the master execution/case/selector semantics at 80/100 and the incoming master-only sources.

The broader master-affected 244-test run retained 14 failures, five errors and two skips. Eleven Traefik failures passed with a short external `RUNNER_TEMP`; five I12 path errors reproduced with clean master source; three NGINX/Python failures reproduced with current Parent `7c498c19`. These failures are not reported as a full-suite PASS. For this documentation consolidation, `rtk bypass make check-documentation PYTHON="$PYTHON"` passed (376 EN/DE pairs), `rtk bypass make test-change-record-contract PYTHON="$PYTHON"` passed 4/4 tests, and `rtk bypass git diff --check` exited 0. Here `$PYTHON` denotes the selected Framework-owned interpreter; exact executed commands/results are retained in external run `chat05-framework-cr-consolidation-20261203`.

The later H1 source follow-up passed **41/41 observer tests** and **21/21 Admission/Retention/Dispatch tests**; after the final origin/constraint correction, Dispatch passed **7/7** again. These reported focused runs used synthetic build/version admission where declared and do not establish native Host PASS. The earlier published integration head `648dcabe` passed all seven CI workflows, but its Cloud Gate OK still contained one new OPEN `python:S7500` issue; the local Admission follow-up changes the comprehension to `dict(...)`. A fresh Cloud analysis remains required after publication.

The six-document EN/DE follow-up passed `rtk bypass make check-documentation test-change-record-contract PYTHON="$PYTHON"` with the selected Framework-owned interpreter: links valid, **408 EN/DE pairs**, **2369 path-reference files**, Change Record contract valid and **4/4 contract tests PASS**, exit 0. External run `chat05-framework-docs-20261203/checks.log` retains the exact command output; this checks documentation only.

## Security impact

Containment, no-follow reads, bounded closed metadata, source/run/profile identity and writer gates are preserved. Records contain no config contents, request/response bodies, credentials or raw sensitive diagnostics. Cleanup uncertainty cannot become successful absence. Source-quality refactors preserve validation predicates; no product vulnerability remediation or native support follows solely from static checks.

## Documentation and runtime evidence

The EN/DE observer guide and this pair describe the same scope. Earlier source-bound host evidence remains external: No-CRS core allow/deny and the named observer round trip were measured on earlier pairs; the observer retained canonical `NOT_EXECUTED`/zero PASS. H2 attempt 2 on earlier Framework `27ca` observed four HTX extra cases PASS, then the outer host wrapper failed because its child PATH lacked `rtk`; SPOP extras and the aggregate bundle were not produced. Those original failures are preserved. No fresh native host qualification exists for the forward-merged source `d342fcf3` or this documentation update.

## Checks not run

This documentation update runs no host build/runtime or full `test-active`. Fresh merged-pair H1/H2/SPOP acceptance and full active-suite qualification remain open. The user has re-enabled mandatory Secrets scans through the main agent; subagents use the main agent's verified material and do not launch Sonar requests. Published earlier PR heads have their own CI/Cloud evidence; CI and applicable Cloud gates with zero new OPEN/CONFIRMED issues must be checked anew for the eventual published head.

## Limitations and residual risk

Hostruntime receipts cover the No-CRS core allow/deny contract. Other connectors, CRS and broader lifecycle acceptance keep their own contracts. Host-buffered SPOP P2 sampling cannot fulfill generic incremental `h2_phase2_deny`. H2 bundles retain `catalog_promotion=not_performed`. The named H1 route remains `test_only_observer` and may earn eight canonical PASS only from a new complete native original receipt; its current source contract and synthetic tests are not that receipt. Fresh Strict/Reject native host proof and historical fixture questions remain open. Earlier PASS observations cannot qualify new source pairs.

## Final diff and review status

The consolidation retains this single task-owned EN/DE pair and removes 22 redundant task-added pairs, preserving master-owned reports including B11. The record covers subsequent implementation and validation follow-ups as well as documentation consolidation. Parent product changes remain a separate external PR; this Framework change does not update the Parent gitlink or MRTS. Prior independent source review found no new semantic blocker; final publication review, current-head CI/Cloud and integration verification remain required. No merge is claimed by this record.
