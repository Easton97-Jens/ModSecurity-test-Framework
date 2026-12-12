# Change record

**Language:** English | [Deutsch](20261211-02-haproxy-h2-native-observation.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261211-02-haproxy-h2-native-observation |
| UTC date | 2026-12-11 |
| Framework base revision | `6ba50a73bd4e828218d2e0a8518e44db62972e6a` |
| Issue or pull request | H2 follow-up candidate; PR delivery pending. |

## Motivation and problem statement

The HAProxy H2 validators must reject missing or contradictory native P4
observations. A rule decision or a report label alone cannot establish match
completeness, the actual host action or isolation of another stream. Native
P2 evidence also needs a legitimate POST control with independently observed
upstream body identity.

A bounded investigation of three historical expected-403/observed-200 HAProxy
fixtures found rule/fixture mismatches: the original request headers use Title-Case
while their operators search lowercase names, and the malformed XML case tests a
bare XML target instead of the parser-error flag. The diagnostic compared native
ModSecurity, atomic Binding and HTX streaming Binding with identical inputs.

## Affected components and security boundaries

The change affects the separate HTX and SPOP/HTX H2 adapters, their reusable
bundle validator, the SPOP observer builder and focused regression tests.
It joins original Common/native records, owner/handle/lease identities,
client wire observations and upstream facts. The Parent owns the native P4
producer and runtime behavior; this Framework change validates their evidence.

## Acceptance criteria

Healthy P4 owner snapshots require the expected native matches and one complete
observation, including a complete zero-match MIME control. Incomplete,
foreign, duplicated, misphased or contradictory records fail admission.
Any later host outcome must preserve owner identity and ordering. The benign
POST requires native EOS/counters and independent upstream body identity.
Full H2 profile admission requires all twelve selected cases. A selected
subset remains a partial profile result and cannot establish completeness.

## Alternatives considered

A healthy Allow result without complete native observations would accept a
missing producer path. Requiring healthy EOS/counters on the legacy denied
SPOP P2 row would invent evidence unavailable from that producer. The chosen
contract verifies the real denial and exact client bytes there, while keeping
complete healthy EOS/counter proof mandatory for the legitimate POST.

## Implementation decision

Both explicit H2 specialist campaigns without `--case` select all twelve
cases, including Off, Reject, high-limit and MIME controls. Bundle validation
accepts explicit `required_cases`; its CLI provides
`--require-complete-profile`. Selected originals may pass independently,
while `complete_profile` is false until the entire case set is present.
Default active-inventory selection is unaffected.

Native P4 `rule_match` rows must precede exactly one `phase_complete` with
reason `native_phase4_matches_complete`. The logged benign rule is `1100302`;
the MIME control expects no match. `observation_incomplete`, incorrect body
counters and unexpected phases fail validation. A later `host_outcome` must
follow the snapshot and agree on owner, host action, transport and visible
status. Absent OUTCOME leaves host effect unobserved.

SPOP closes the native handoff/claim sets and joins unique handle/lease
identities to owner EOS and the HTX transaction. Companion Reject uses its
actual v3 owner-EOS and typed native abort witnesses with original wire
observations; a fabricated Common BODY_LIMIT record is rejected. The SPOP
observer builder inserts logging immediately after the native EOS call and
preserves following production statements; missing, changed and duplicate
anchors fail its regression tests.

The two affected REQUEST_HEADERS_NAMES fixtures now apply `t:lowercase` to
the header-name value before matching. The malformed XML fixture checks
`REQBODY_ERROR @eq 1` in phase 2, matching its parser-error intent. The
existing rule IDs, expected 403 status and original request bytes remain.
These changes affect Framework test definitions, not Parent runtime behavior.

## Changed files and tests

Changes cover `haproxy_h2_acceptance.py`, `haproxy_spop_h2_acceptance.py`,
`haproxy_h2_bundle.py`, `prepare-haproxy-spop-h2-test-build.py`, four H2 test
modules, `tests/runners/native_h2_probe.py` and the paired HAProxy harness
READMEs. The probe binds the request body actually sent by SHA256. SPOP admits
a generic teardown error only for the selected target together with independent
client-RST or upstream-abort evidence. Negative tests mutate completeness,
phase, owner claims, counter values, upstream body identity, OUTCOME ordering
and contradictions, teardown causes, required case selection and builder anchors.

The same Framework branch also changes three HAProxy case YAMLs:
`duplicate_header_case_normalization_gap.yaml`,
`v3_request_headers_names_lowercase_runtime_difference.yaml`, and
`xml_request_body_malformed_connector_gap.yaml`. The generated test-selection
archive was regenerated and checked; these three YAML edits did not change its output.

## Commands and results

The implementing workers ran the focused modules with Python 3.15.2, explicit
Parent/Framework roots and revisions, and external task storage. The main
agent performed Secrets scans before protected source and log reads.

| Check | Exit code | Result | Portable task reference |
| --- | --- | --- | --- |
| HTX and P4-mode unittest modules | 0 | 31/31 tests PASS at the earlier component checkpoint. | `chat05-continuation-20261211/h2-htx-validator/test05.stderr.log` |
| SPOP and bundle unittest modules | 0 | 30/30 tests PASS at the earlier component checkpoint. | `chat05-continuation-20261211/spop-bundle-h2-validator-04.stderr.log` |

The earlier checkpoints precede subsequent security corrections. The combined
validator checkpoint (`fix6`) passed 39/39 tests,
exit 0, with the following reproducible module selection in the explicit
Parent/Framework environment:

```sh
python -m unittest \
  connector_suite.modsecurity_connector_tests.test_haproxy_h2_acceptance \
  connector_suite.modsecurity_connector_tests.test_haproxy_spop_h2_acceptance
```

The added negative mutations cover retained disruptive P4 outcomes, extra
abort or technical-error rows, precommit denials, interrupted targets and
duplicate/foreign Common records. The retained stderr reports a nonfatal
ResourceWarning for a preflight log handle; the unittest result is `OK`.
This component result supplies no native host or H2 stream proof.

The earlier four-module regression passed 65/65 tests, exit 0, after the
real-host SPOP normalization correction. Its portable task log is
`chat05-continuation-20261211/h2-framework-fourmodules-realhostfix.stderr.log`.
An independent replay of the four formerly failing real cases and their
negative controls passed 87/87 assertions. The replay covers P3, Safe,
client cancellation and upstream reset; it is separate from the complete
native profile runs below.

A bounded external native differential at Parent `00ce6e8e` and Framework
context `b24dbe79` compiled and ran 17 inputs through three API paths:
51 executions, zero native-versus-Binding disagreement. Title-Case original
header inputs allowed 200 until `t:lowercase` restored 403/P1; the original
malformed XML input allowed 200 with bare `XML` and `XML:/*`, while
`REQBODY_ERROR @eq 1` denied 403/P2. Four legitimate controls allowed 200.
This task-only diagnostic is recorded in
`chat05-continuation-20261211/historical12-native-probe/summary.json` and is
not a canonical HAProxy host rerun. The
[ModSecurity variable reference](https://modsecurity.org/docs/3-reference-manual/3-3-variables/#reqbody_error)
documents the parser-error flag.

After the merge of Framework master `791b980f`, the nine focused HAProxy
H1/H2/checker modules passed 153/153 tests with Python 3.15.2 and a short
external runtime path. The archive and inventory generator checks, staged
diff check and `make check-documentation` passed. The two earlier aggregate
unit invocations failed because their explicit runtime path/profile inputs
were incomplete; they are not passing evidence.

## Security impact

Admission fails when a healthy snapshot, source identity or native/host/client
correlation is missing or contradictory. The bounded observation contract
preserves the distinction between an engine decision and its physical host
and client effects. These fixture tests do not establish connector security
remediation or production readiness.

## Documentation and runtime evidence

The EN/DE harness README additions describe the twelve-case specialist
selection, partial-profile semantics, P2 producer boundary, native P4
completeness and separate host outcomes. Bundle reopening and source/run
binding remain required. `catalog_promotion` remains `not_performed`.
The prepared HTX/SPOP builds passed at Parent `d8b629e135d8090ce4130b61bbf05a7a8f6e3162`
and Framework `15dfb99ed7bb8294e4bf2872b7e7da8b288de61a`.
`h2-htx-dec12-06` and `h2-spop-dec11-04` each passed twelve native profile cases
and separate bundle revalidation with `complete_profile=true`, `evaluated=12`
and no case-level `NOT_EXECUTED`. Portable task references are
`chat05-continuation-20261211/h2-htx-runtime-06/report.json`,
`chat05-continuation-20261211/h2-spop-runtime-04/report.json` and the matching
`h2-htx-runtime-06.bundle-validate.stdout.log` and
`h2-spop-runtime-04.bundle-validate.stdout.log` under the same task root.

- HTX receipt: `02f62d7984cc63735648ea976a31860e550cc8489a8e93c967700c5ae88feb52`
- SPOP receipt: `86a45865ce5c96e7a682d3cdbb15712c5c6486ec8c80ed18dd6bb63b2af65ef4`

A later integrated candidate at Parent `f4650ba75be1a10ebed1a7555665fd0656e115a5`
and Framework `6477b167c6316f8d42b0a90b9cecb20454f163a9` had fresh
source-bound test-only SPOA and HTX builds. Native runs
`h2-htx-dec12-integrated-02` and `h2-spop-dec12-integrated-01` each passed
all twelve selected profile cases with zero case-level `NOT_EXECUTED`.
Independent `--require-complete-profile` bundle reopening passed with
`evaluated=12` for both. The HTX receipt is
`ef5951f51483f9c7644d84fc7627529eefc87663f5a7bcd5308e5235d25835ae`;
the SPOP receipt is
`b70fa0cd0ac35a466f36336b38d6a7cdcd7175a17a1990aea8b698d426f66c08`.
The portable task roots are `chat05-continuation-20261211/h2-integrated-htx-run-02`
and `chat05-continuation-20261211/h2-integrated-spop-run-01`.
The initial HTX attempt under the default sandbox stopped in host preflight
before case execution; the authorized host-rights retry produced the PASS above.
Those receipts qualify only their exact recorded source pair. After the
Framework master merge and the three fixture-rule corrections, the candidate
`6ba4e2c12d2a7b63ef6063686ecc2dd9c2c423fb` was rebuilt with Parent
`f4650ba75be1a10ebed1a7555665fd0656e115a5`. Native HTX run
`h2-fw6ba-htx-native-02` and SPOP+HTX run `h2-fw6ba-spop-native-02`
each passed all twelve profile cases with zero case-level `NOT_EXECUTED`.
Independent `--require-complete-profile` reopening passed with
`evaluated=12` and `complete_profile=true` for both. The HTX receipt is
`feb48e1f616b7ae21d9e48b8bfa1123b7832c38705552df8b2aa844898835a29`;
the SPOP receipt is
`ffdbe8f670e9ff7c66e2e4cfae7e1e93c7b7a45674faf48bc4bf694c87cf7189`.
Both task roots live under `chat05-continuation-20261211/`. The first
default-sandbox HTX attempt stopped at host preflight; the host-rights retry
produced the recorded result. The first SPOP invocation stopped before
cases because its external storage root was too narrow; the corrected
invocation produced the recorded result. A later source head needs its own
qualification.

For all three recorded source pairs, `catalog_promotion` remains
`not_performed`; the SPOP report records `full_acceptance_campaign=NOT_RUN`.
The historical 51 cases and full active matrix remain open.

After integrating Framework master, 71/71 H1 tests and 65/65 H2 tests
passed with exit 0. The H1 P3 fixture adds five native precommit denial fields
from a real host row; ten mutations check missing or contradictory values.
Portable task logs are
`chat05-continuation-20261211/h2-merge-h1-fourmodules-v2.stderr.log` and
`chat05-continuation-20261211/h2-merge-h2-fourmodules-v2.stderr.log`.
Inventory/archive generators and documentation, link, bilingual, repository
path and Change Record checks passed with a populated Parent checkout.

## Checks not run

Native HAProxy host reruns of the three corrected YAMLs, CI for the final
revision, SonarQubeCloud quality gate with zero new issues,
Parent gitlink/pin integration and PR delivery remain pending. Each recorded
native profile receipt qualifies only its named exact Parent/Framework source
pair. Every later PR head requires fresh host qualification and applicable
gates.

## Limitations and residual risk

The component tests establish validator behavior on their fixtures. The
recorded native profile runs separately qualify H2 reset scope, peer/follow-up
survival, cleanup and native producer output for their selected profiles and
source pair. A single-case PASS remains a partial profile result. Canonical
catalog promotion and the full active campaign require their own execution
and admission paths.

## Final diff and review status

This record covers the H2 candidate and three HAProxy fixture corrections. Main-agent review, current-revision
gates and delivery remain pending. Logs, request/response payloads and secrets
are retained outside this record.
