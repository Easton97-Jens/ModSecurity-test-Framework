# Retire Envoy and Traefik implementation paths

**Language:** English | [Deutsch](CR-20261222-retire-envoy-traefik.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261222-retire-envoy-traefik |
| Date (UTC) | 2026-12-22 |
| Base revision | 412e200b6950bdaa5b79e75a641415056f138f17 |

## Motivation and problem statement

The Parent already retains four native C/C++ product routes, but Framework adapters, provisioning, frozen source objects and shared registries still referenced retired Envoy/Traefik implementations. These paths could no longer provide their declared runtime.

## Affected components and security boundaries

Framework-owned test adapters, shared runtime collectors, schemas, case/source inventories, CI action sources and documentation. Apache, NGINX, HAProxy HTX and patched lighttpd remain supported product routes. MRTS is unchanged and read-only.

## Acceptance criteria

Remove retired implementation and invocation paths; retain native controls and bounded default selection; regenerate current source bindings and package/definition catalogs; reject retired action reintroduction; deliver independently of the Parent gitlink.

## Alternatives considered

Keeping dead adapters would continue broken registrations. Broad removal of build/test/CI infrastructure would remove native verification. Retire only feature-owned code and obsolete dependencies while preserving shared native mechanics.

## Implementation decision

Delete 358 retired paths, including Go adapters, old provenance/probe helpers, the Traefik-only closure and exclusively retired frozen objects. Prune shared routes rather than allowing fallback producers. Preserve the immutable action-authority snapshot and register exact, absent retired sources; the amended shared lighttpd action retains its baseline hash and an exact new digest.

## Changed files and tests

Runtime/provisioning registries; No-CRS collectors and schemas; package catalog; active inventory; native H2 registry; source map; generic security-test fixtures; paired current guides. Retire 24 obsolete Envoy Go-updater selectors with 48 declared cases, including two former core cases. Retained native case contracts remain selected. The non-NGINX opt-in H2 registry now has 31 native cases; registration proves no host execution.

## Commands and results

151 focused runtime-component, provenance, action-authority, H2 registry, public API and maintenance tests passed. 106 native metadata/profile/observation tests and 102 synchronizer/candidate/handoff tests passed in earlier focused runs. All 33 selected core Python executions passed through canonical inventory admission. Three Common C tests each passed plain and ASan+UBSan modes against libModSecurity 3.0.19; parser: 31 cases passed in each mode. Current contract catalog generation/check and exact source-binding maintenance passed. Import cleanup preserves the complete non-import AST. Ruff F401/F821/F822/F823/F841 passed; the broader lint comparison found no newly introduced diagnostic.

The complete Framework CI-security discovery passed 468 tests. Ten additional TLS/native configuration tests and 51 shared native runtime-security, handoff and example tests passed. Obsolete example assumptions now follow the current four-route selection. The shared smoke helper has no Envoy/Traefik launch functions. The coverage summary is visibly marked stale through its native stamp API; historical counts are not presented as fresh results.

Three additional active-pin regressions for mismatched values, embedded duplicates and snapshot re-entry passed using the retained lighttpd pin; every rejection assertion remains enforced.

The current-head Sonar review found an empty retired-connector condition and excessive nesting in action-source validation. The generic YAML metadata path is now direct; a dedicated helper retains all retired-source content, immutable-hash, file and ancestor-symlink rejections. Three redundant pass statements were removed. The native runner tests retain log confinement, actual-target recording and protocol-profile rejection without requiring retired launch paths. The combined regression run completed 110 tests successfully with three existing trust-boundary skips. The current contract archive was regenerated through its native API; the lint delta introduces no diagnostic.

## Security impact

Native validation, provenance, payload redaction, worker/path authority, mandatory receipts, test limits, compiler warnings and CI gates remain enforced. The immutable action lock is preserved byte for byte. Retirement accepts absence only for the two exact registered retired sources and rejects files or symlinks reintroduced at those paths.

The two existing historical record links to the removed Traefik guide now point to their unchanged originals at commit 412e200b. Historical claims and test counts are unchanged; no additional report is created.

## Documentation and runtime evidence

Paired current guides describe the native routes and remove retired invocation instructions. External run c-only-latest-lib.gKIPdB contains the source/SDK/build/runtime evidence. Product compatibility used official libModSecurity 3e7c72a5da28805b9b39b1f08da86eebe4b48aa1 (3.0.19) and pinned Framework 412e200b harnesses: Apache 2.4.66 and NGINX 1.31.11 Allow/P1/P2; HAProxy 3.2.28 HTX compact P1-P4/Safe; patched lighttpd 1.4.85 standalone P1 Allow/Block. Dynamic library resolution was verified for each.

## Checks not run

No full CRS, H2/H3, historical I12 or lighttpd P2-P4 campaign was run. Those require their own selected host/protocol evidence. Historical reports and migration metadata remain historical, not fresh runtime proofs.

## Limitations and residual risk

New Framework cleanup code has focused offline/unit validation; latest-library live traffic used the previously pinned harnesses. A final committed Parent/Framework runtime combination needs the separate integration/pin workflow. Parent prerequisite PR #582 removes the obsolete synchronizer requirements. No Framework merge or Parent gitlink change is included here. The added version audit is read-only and updates no dependency pins.

## Final diff and review status

Reviewed the retired-only ownership, retained native controls, exact action authority, generated catalogs and staged deletion list. Delivery remains a topic PR with current-head CI and Quality Gate required before independently authorized integration.
