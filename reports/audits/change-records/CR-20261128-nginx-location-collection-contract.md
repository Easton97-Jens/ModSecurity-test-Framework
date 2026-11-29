# Change Record: CR-20261128-nginx-location-collection-contract

**Language:** English | [Deutsch](CR-20261128-nginx-location-collection-contract.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261128-nginx-location-collection-contract |
| Date (UTC) | 2026-11-28 |
| Base revision | `853ee5486f8dfde6252499510426f8dd3d0b0020` |

## Motivation and problem statement

The Parent NGINX connector takes over upstream ModSecurity-nginx PR #423
(head `44522ef29ac7489f8074f9c46f01e70cbc5376ef`). NGINX's terminal header
filters turn a relative `Location` into an absolute URL after the connector
has run, so the rules saw the relative value. The Parent fix passes the
absolute value that NGINX sends to libModSecurity, without changing NGINX's
own header.

`check-nginx-common-adoption.py` pins the exact shape of
`ngx_http_modsecurity_add_response_headers()`: every chained header must be
submitted as it is. The #423 loop therefore fails two contracts ("reviewed
validated wrapper surface" and "reviewed synthetic and chained traversal").
The Parent runs this check through `make lint`, so the Parent change cannot
pass until the Framework accepts the reviewed #423 shape.

## Affected components and security boundaries

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`

Boundary: the validated Common response-header sink. Each chained NGINX
header must reach libModSecurity exactly once through
`ngx_http_modsecurity_add_n_response_header()`, and the connector must not
change NGINX's response headers.

## Acceptance criteria

- The checker accepts the existing pre-#423 collection unchanged.
- The checker accepts the reviewed #423 collection: the same synthetic loop,
  chained traversal and single validated wrapper call; only
  `headers_out.location` goes through `ngx_http_modsecurity_location()`; the
  name changes to `Location` only when the value changes; a helper failure
  returns `NGX_ERROR`.
- The Location helper is pinned as read-only: it starts from NGINX's value,
  keeps non-relative values and `absolute_redirect off` unchanged, allocates
  from `r->pool`, is called exactly once, uses no `goto`/`switch`, and never
  stores into `r->headers_out.location` or its members.
- A mixture of both shapes, an unguarded substitution, an ignored helper
  failure, an unconditional rename, a stale sanity record, an inactive extra
  helper call and any store into NGINX's header are rejected.
- The wrapper call count (`EXPECTED_HEADER_VALIDATED_RESPONSE_HEADER_WRAPPER_CALLS = 10`)
  is unchanged.

## Alternatives considered

- Replacing the pre-#423 contract with the #423 contract only: rejected. The
  Parent pins the Framework, so any Parent revision without the #423 source
  would fail after a Framework pin update. Accepting both reviewed shapes keeps
  the merge order independent.
- Restructuring the upstream helper to avoid `else if` so that the generic
  structured-control-flow detector applies: rejected to keep the Parent source
  close to upstream. The helper instead forbids non-linear control flow and
  every store into NGINX's header.

## Implementation decision

The checker gains Location-mirroring variants of the prefix, chain-traversal,
wrapper and sanity-block contracts, a read-only Location helper contract and
an explicit host-write pattern. The traversal contract passes when exactly one
of the two fully pinned variants holds; the wrapper-surface contract requires
exactly one wrapper match of either variant and the unchanged call count.
Comments and string literals stay outside the active-code contract; the
literal `"Location"` name and the helper's fragments are checked in the
literal-preserving view.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`:
  `test_direct_and_location_mirroring_collections_are_accepted` and
  `test_location_mirroring_collection_rejects_unsafe_variants` (11 rejected
  variants), using fixture conversions in both directions so that the tests
  hold for a Parent tree of either shape.
- `reports/audits/change-records/CR-20261128-nginx-location-collection-contract.md`
  and `.de.md`.
- `connector_suite/reports/testing/test-selection-archive.generated.json`,
  regenerated with `connector_suite/modsecurity_connector_ci/tools/update-test-archive.py`
  in a follow-up commit after the PR's `scaffold-lint` check reported the
  stale archive: it registers the two new tests as on-demand definitions
  (8517 → 8519) and the new source digest. No default active case is added.

## Commands and results

The Parent-provisioned Framework-lock environment `venvs/framework` below
the external Codex state root (Python 3.15.2) was used, because the path
named in `.codex/context/python-policy.md` does not exist on this host.

| Command | Parent tree | Result |
| --- | --- | --- |
| `check-nginx-common-adoption.py` | Parent branch `claude/nginx-upstream-sync-20261128` (#423 shape) | 77 PASS, 0 FAIL |
| `check-nginx-common-adoption.py` | Parent `48c4672dc07458411288570515bb8357f1e9e581` (pre-#423 shape) | 77 PASS, 0 FAIL |
| `python -m unittest` (7 selected collection tests) | both trees | OK, 7 tests each |
| `ON_DEMAND_TESTS=1 python -m unittest modsecurity_connector_tests.test_nginx_common_adoption` | both trees | OK: 122 tests against each tree (1639 s with the #423 tree, 1591 s with the pre-#423 tree); still running when the first commit was made |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` | n/a | inventory passed; archive failed until regenerated, then passed |
| `make check-change-records`, `make check-bilingual-docs`, `make check-doc-links` | n/a | passed |
| `python -m py_compile` on both changed files, `make test-change-record-contract` | n/a | passed |

## Security impact

The contract stays fail-closed: a header can reach libModSecurity only through
the validated wrapper, and the only accepted difference is the absolute
Location value that NGINX itself sends. Stores into NGINX's Location header
are rejected, so the check also guards against a connector that would rewrite
the response it inspects.

## Documentation and runtime evidence

No reader-facing Framework documentation describes these internal contract
patterns. Runtime evidence for the Parent change (NGINX 1.31.8, H1 and H2/TLS,
before/after) is recorded in the Parent Change Record
`CR-20261128-nginx-upstream-access-and-response-headers`; it is an external
dependency, not Framework evidence.

## Checks not run

- No Framework runtime or matrix run: the change affects only a static
  source contract and its tests.
- Pull-request CI and the SonarCloud Quality Gate are evaluated on the PR head and recorded in the pull request, not in this record.

## Limitations and residual risk

- The pre-#423 shape stays accepted until it is retired in a later change.
- The helper contract pins the reviewed upstream fragments; a later upstream
  revision of #423 needs a matching contract update.
- `test_nginx_common_adoption.py` is an archived module that runs only with
  `ON_DEMAND_TESTS=1`.

## Final diff and review status

The final diff covers the checker, its test module, the regenerated
specialist archive and this Change Record pair, and was reviewed before each
commit. The focused checks above passed, and the full archived test module
passed with 122 tests against both Parent trees. A
Framework merge does not update the Parent gitlink; that is a separate
Parent step.
