> Generated file - do not edit manually.
>
> Generated at: `2026-12-14T11:26:07Z`
> Verified run id: `148f300c359b`
> Data source policy: `verified-inputs-only`
> Generator: `framework:ci/reporting/generate-case-matrix.py`
> Make target: `generate-test-matrix`
> Owner: `runtime`
> Severity: `informational`
> Connector SHA: `148f300c359b4de2200983257bbd879a965b1703`
> Framework SHA: `148f300c359b4de2200983257bbd879a965b1703`
> Input status: `complete`

# Generated Coverage Summary

**Language:** English | [Deutsch](coverage-summary.generated.de.md)

- Total cases: 554
- RESPONSE_BODY cases: 45
- Verified runtime cases: 0
- Non-verified runtime cases: 554

## By scope
- common: 535
- apache: 2
- nginx: 17
- unknown: 0

## By source
- ModSecurity-apache PR: 4
- mrts: 383
- owasp-modsecurity/ModSecurity-apache#78: 3
- unknown: 164

## MRTS Source Summary
- Total MRTS imported cases: **383**
- Active MRTS cases: **0**
- Pending MRTS cases: **383**
- Unclassified MRTS cases: **383**
- Phase 4 / RESPONSE_BODY MRTS cases: **110**
- Runtime-executable MRTS cases: **0**
- MRTS overlay classifications: **unclassified(383)**
- Apache observed classifications: **-**
- NGINX observed classifications: **-**
- HAProxy observed classifications: **-**

| Corpus | Category | Definitions | Golden tests | Golden rules | Framework cases | Active | Pending | Unclassified | Phase 4 / RESPONSE_BODY | Runtime-executable |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| upstream-config-tests | runnable | 16 | 157 | 15 | 383 | 0 | 383 | 383 | 110 | 0 |
| feature-demo | optional/demo | 9 | 13 | 8 | 0 | 0 | 0 | 0 | 0 | 0 |
| upstream-generated | golden-only | - | 157 | 15 | 0 | 0 | 0 | 0 | 0 | 0 |
| framework-curated | legacy/reference | 16 | - | - | 0 | 0 | 0 | 0 | 0 | 0 |

### MRTS Golden Drift
| Reference | Generated | Golden | Matched | Mismatch | Missing generated | Extra generated |
|---|---:|---:|---:|---:|---:|---:|
| upstream_tests | 157 | 157 | 157 | 0 | 0 | 0 |
| upstream_rules | 15 | 15 | 15 | 0 | 0 | 0 |
| feature_demo_tests | 0 | 13 | 0 | 0 | 0 | 0 |
| feature_demo_rules | 0 | 8 | 0 | 0 | 0 | 0 |

- Duplicate MRTS rule IDs across imported runnable/demo corpora: **0**
- Golden-only references under `tools/MRTS/generated/**` and `tools/MRTS/feature_demo/generated/**` are drift inputs only.
- Feature-demo cases are report-visible as optional/demo and pending unless `MODSECURITY_MRTS_INCLUDE_FEATURE_DEMO=1` passes collision checks.

## By status
- active: 8
- connector-gap: 15
- future: 1
- imported: 136
- pending: 394

## By variable/collection
- `REQUEST_COOKIES_NAMES`: 64
- `ARGS_NAMES`: 62
- `ARGS`: 60
- `REQUEST_COOKIES`: 60
- `RESPONSE_BODY`: 36
- `ARGS:q`: 18
- `REQUEST_BODY`: 10
- `REQUEST_URI`: 7
- `ARGS:test`: 6
- `REQUEST_HEADERS_NAMES`: 5
- `XML`: 5
- `ARGS:a`: 4
- `ARGS:param1`: 4
- `MULTIPART_FILENAME`: 4
- `RESPONSE_HEADERS:Set-Cookie`: 4
- `ARGS:probe`: 4
- `ARGS:payload`: 3
- `ARGS:chain_a`: 3
- `ARGS:chain_b`: 3
- `FILES_NAMES`: 2
- `REQUEST_HEADERS:Content-Type`: 2
- `XML:/*`: 2
- `TX:SCORE`: 2
- `REQUEST_COOKIES:USER_TOKEN`: 2
- `RESPONSE_HEADERS:Location`: 2
- `ARGS:audit`: 1
- `REQUEST_HEADERS:X-PR70-Phase`: 1
- `ARGS_POST:arg1`: 1
- `RESPONSE_HEADERS:Last-Modified`: 1
- `ARGS:foo`: 1
- `FILES`: 1
- `ARGS:name`: 1
- `FILES_COMBINED_SIZE`: 1
- `FILES:filedata1`: 1
- `REQBODY_ERROR`: 1
- `REQUEST_HEADERS:X-Missing`: 1
- `REQUEST_HEADERS:X-Phase`: 1
- `ARGS_COMBINED_SIZE`: 1
- `ARGS_GET`: 1
- `ARGS_POST_NAMES`: 1
- `ARGS_POST:test`: 1
- `REQUEST_HEADERS:User-Agent`: 1
- `REQUEST_HEADERS:X-Entity-Probe`: 1
- `RESPONSE_HEADERS:Content-Type`: 1
- `RESPONSE_HEADERS:X-Missing`: 1
- `RESPONSE_HEADERS:content-type`: 1
- `RESPONSE_HEADERS:Server`: 1

## By phase
- phase 1: 107
- phase 2: 179
- phase 3: 114
- phase 4: 134

## Verification note
- Generated summaries are reporting only and do not replace full runtime evidence from `make smoke-all`.
- RESPONSE_BODY remains non-verified/non-promoted until stable full-smoke runtime evidence exists.
- RESPONSE_BODY remains non-verified/non-promoted; legacy bounded samples and pass-through rows do not prove selected-host support.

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
