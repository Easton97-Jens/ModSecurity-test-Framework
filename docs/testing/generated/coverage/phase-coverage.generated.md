> Generated file - do not edit manually.
>
> Generated at: `2026-12-14T11:17:14Z`
> Verified run id: `148f300c359b`
> Data source policy: `verified-inputs-only`
> Generator: `framework:ci/reporting/generate-case-matrix.py`
> Make target: `generate-test-matrix`
> Owner: `runtime`
> Severity: `informational`
> Connector SHA: `148f300c359b4de2200983257bbd879a965b1703`
> Framework SHA: `148f300c359b4de2200983257bbd879a965b1703`
> Input status: `complete`

# Generated Phase Coverage

**Language:** English | [Deutsch](phase-coverage.generated.de.md)

| phase | case_count | top_variables | status_distribution |
|---|---:|---|---|
| 1 | 107 | REQUEST_COOKIES_NAMES(19), REQUEST_COOKIES(15), ARGS(10), ARGS_NAMES(8), REQUEST_URI(7) | active:2, imported:36, pending:69 |
| 2 | 179 | ARGS_NAMES(22), ARGS:q(18), ARGS(18), REQUEST_COOKIES(15), REQUEST_COOKIES_NAMES(15) | active:4, imported:73, pending:102 |
| 3 | 114 | ARGS(16), ARGS_NAMES(16), REQUEST_COOKIES(15), REQUEST_COOKIES_NAMES(15), RESPONSE_HEADERS:Set-Cookie(4) | active:1, imported:11, pending:102 |
| 4 | 134 | RESPONSE_BODY(32), ARGS(16), ARGS_NAMES(16), REQUEST_COOKIES(15), REQUEST_COOKIES_NAMES(15) | future:1, imported:20, pending:113 |

## Data Sources

| Value | Source | Source Hash | Verified Run ID | Status |
|---|---|---|---|---|
| Declared input | `connector_suite/config/testing/import-status.json` | `5eea82df1ded18c34bbc8cf6fc5992572edaa6723a33b6dd4a0b49ee00ab5a4f` | `148f300c359b` | present |
| Declared input | `docs/testing/runtime-validation-snapshot.json` | `f5594b18041c8146c6ca3adc51414b56777df742eb35ae883f3e1956e7161cbe` | `148f300c359b` | present |

## Data Availability / Missing Information

| Input | Status | Notes |
|---|---|---|
| `connector_suite/config/testing/import-status.json` | present | input file available |
| `docs/testing/runtime-validation-snapshot.json` | present | input file available |
