# Admit the NGINX HTTP/1 header-limit 431 and native P2 evidence

**Language** | [Deutsch](CR-20261203-nginx-h1-header-limit-contract.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261203-nginx-h1-header-limit-contract |
| UTC date | 2026-12-03 |
| Framework base revision | `5963900cf3a89c66253dc7c9a79e6f6cbd7be70a` |

## Motivation and problem statement

Parent pull request #502 changes the NGINX request path in two ways:

- `ngx_http_modsecurity_initialize_request` answers HTTP 431 when an HTTP/1.0 or HTTP/1.1 request exceeds the aggregate header count or byte limit. The check runs before the Common request mapper copies the header list.
- The request-body path records native P2 evidence in `ctx->request_body_evidence`: append calls, a zero append return and the Engine-retained prefix length. An optional completion event reports this evidence.

Two Framework checks reject this Parent:

- `check-nginx-common-adoption.py` admits exactly one return before the mapper, the `500` for a missing context.
- `test_nginx_request_native_results.py` compiles the real request-body functions against its own types. The fixture does not know the new members or the two new calls, so it fails to compile.
- `test_nginx_p1_completion_source.py` and the B09 regression in `test_nginx_error_page_intervention.py` compile request functions as well. They miss the evidence member, the 431 macro and the completion seam.

## Affected components and security boundaries

The change touches the NGINX Common adoption check, its checker tests and the request-body fixture. It changes no product code, compiler flag or runtime harness.

## Acceptance criteria

- The adoption check accepts the current Parent without a 431 block. It also accepts exactly one fixed HTTP/1 aggregate-limit block placed between the `500` context return and the mapper propagation.
- The block must:
  - guard on HTTP/1.0 or HTTP/1.1;
  - call `ngx_http_modsecurity_header_metrics_checked` on `r->headers_in.headers`;
  - compare its result with `NGX_MODSECURITY_HEADER_METRICS_LIMIT`;
  - log the error;
  - set `ctx->intervention_triggered`;
  - return the macro `NGX_HTTP_MODSECURITY_REQUEST_HEADER_FIELDS_TOO_LARGE`.

  The macro is defined once, as `431`.
- The check rejects each of these variants:
  - a success return;
  - malformed entries classified as 431;
  - a missing terminal marker;
  - a missing HTTP/1 guard;
  - a different status value;
  - a second block;
  - a block after the mapper.
- The fixtures compile against both Parent layouts. The evidence cases run only when the Parent records the evidence.

## Alternatives considered

- Moving the limit check after the mapper would keep the old shape. However, the mapper already answers `400` for too many headers, so 431 would never be reached.
- Changing the mapper status would weaken the separately reviewed mapper status contract.
- Removing the single-return condition would admit arbitrary early returns. The fixed block admits only the reviewed one.

## Implementation decision

- `check-nginx-common-adoption.py` gains `request_header_limit_rejection_pattern` and `request_header_limit_classification_is_bounded`. The existing pre-mapper condition now requires that predicate instead of a fixed count of one, and the first return must still be `NGX_HTTP_INTERNAL_SERVER_ERROR`.
- `test_nginx_common_adoption.py` uses the Parent's block, or inserts it into an older Parent, and checks one accepted case and seven rejected drifts.
- The fixture declares `request_body_evidence` and provides external seams for `msc_get_request_body_length` and `ngx_http_modsecurity_request_body_completion_log_event`. A Parent without the evidence does not call these seams, and because they are external, an unused seam raises no `-Werror` error. Three new cases check:
  - the append counter;
  - the zero append flag;
  - the retained prefix;
  - one completion event on success and none after a failed body phase.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py` (2 new tests, 7 rejection subtests)
- `connector_suite/modsecurity_connector_tests/test_nginx_request_native_results.py` (3 new tests)
- `connector_suite/modsecurity_connector_tests/test_nginx_p1_completion_source.py`: evidence member; the 431 macro is copied from the Parent's `access.c` when present
- `connector_suite/modsecurity_connector_tests/test_nginx_error_page_intervention.py`: external completion seam for the B09 regression
- `connector_suite/config/testing/active-cases.json`: source digest of the fixture test; `test-selection-archive.generated.json` regenerated.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `python -P -m unittest test_nginx_request_native_results`, Parent #502 with its Sonar follow-up | 0 | OK, including the 3 evidence cases | `p502fc` |
| Same module, Parent `master` | 0 | OK, 3 evidence cases skipped | `p502fm` |
| `check-nginx-common-adoption.py`, Parent #502 and Parent `master` | 0 | 77 PASS each | `p502chk` |
| `python -P -m unittest test_nginx_common_adoption`, Parent #502 | 0 | 125 tests OK, including the 2 new tests | `p502a` |
| `make check-change-records`, `check-bilingual-docs`, `check-doc-links` (the last with a populated Parent submodule) | 0 | PASS | n/a |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` | 0 | `INVENTORY_BINDINGS_VERIFIED`; archive matches | n/a |

## Security impact

The early 431 return stays fail-closed: it marks the transaction as intervened and ends the request before the Common mapper and the request-header phase. Malformed header entries keep the mapper failure path. The check still rejects every other early return before the mapper.

## Documentation and runtime evidence

This record covers source contracts and a compiled fixture. Live NGINX evidence for the seven H1 and P2 boundary cases stays with the Parent pull request and the Framework H1 runner work.

## Checks not run

- Live NGINX hosts: the Framework change touches no runtime harness.
- SonarQube Cloud runs on the pull request.

## Limitations and residual risk

The admitted block is a fixed shape. A different Parent formulation of the same limit fails loudly and needs a reviewed contract update.

## Final diff and review status

Review the check extension, its tests, the fixture seams and the digest together with Parent #502.
