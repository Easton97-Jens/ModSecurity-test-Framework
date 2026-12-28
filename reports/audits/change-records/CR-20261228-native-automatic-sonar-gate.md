# Change Record: native Automatic Analysis Gate contract

**Language:** English | [Deutsch](CR-20261228-native-automatic-sonar-gate.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261228-native-automatic-sonar-gate |
| Date (UTC) | 2026-12-28 |
| Base revision | `7014c18a4180ed95f6451ce1f0856a998fc0d589` |

## Motivation and problem statement

The native project's manual scanner conflicts with its enabled Automatic Analysis. The maintainer selects keeping Automatic Analysis and checking the Gate of the exact selected commit. The Framework's closed native workflow contract correctly rejects a changed workflow until a separately reviewed contract exists.

## Affected components and security boundaries

Framework-owned workflow validation, one reviewed YAML fixture and explicit specialist regressions. Parent product code, Parent pins and MRTS remain outside this diff. The Parent workflow change is a separate delivery dependency.

## Acceptance criteria

Accept both the unchanged reviewed scanner and the exact reviewed automatic-Gate workflow. Reject mutations of source, master-only dispatch, permissions, endpoint, timeout, revision matching and analysis-ID binding. Prove successful and failing API behavior with isolated synthetic responses. Preserve exact project properties and default inventory.

## Alternatives considered

Disabling Automatic Analysis would change the selected service mode. Ignoring the structural hash or accepting arbitrary API scripts would open the closed contract. Neither is used. A second closed workflow identity preserves the prior scanner contract.

## Implementation decision

Add the automatic-Gate structural digest and its single checkout Action identity. Every other workflow byte remains bound after the existing canonical Action maintenance normalization. The reviewed fixture contains the helper entirely inside YAML. Public read-only API requests require an analysis with the exact revision and an OK Gate with nonempty OK conditions.

## Changed files and tests

Update test_ci_security_workflows.py; add the reviewed native_automatic_sonar_gate.yml fixture and test_native_automatic_sonar_gate.py. Update the paired source-profile guide and this paired record. The two existing inventory/archive metadata files are derived through their official tools. The selected specialist checks cover 17 API scenarios, 12 closed-contract mutations and four existing scanner-contract methods. Default selection remains 50 executions / 60 cases; three new specialist definitions remain archived and require explicit selection.

## Commands and results

With explicit native candidate context and ON_DEMAND_TESTS=1, python -B -m unittest modsecurity_connector_tests.test_native_automatic_sonar_gate -v first reports one expected closed-contract failure; all API scenarios already pass. The final combined selection of that module and modsecurity_connector_tests.test_ci_security_workflows.NativeCppSonarContractTests passes seven methods, exit 0. An earlier singular legacy class-name selection error is retained separately. update-inventory-bindings.py --apply changes exactly one existing source SHA; update-test-archive.py derives the associated archive and three specialist definitions. Both generators' --check modes pass. An independent comparison proves every default selector and all other inventory data identical. Both record checkers pass; Framework links and 96 language pairs pass. The full native candidate make --no-print-directory quick-check with explicit PYTHON, PYTHON_BASE and FRAMEWORK_ROOT exits 0. The optional NGINX/HAProxy C17 host compile checks remain BLOCKED in this lint context. Earlier rejected source/metadata and Windows-archive file-mode setups remain recorded; only task-owned file modes were restored to 0644.

## Security impact

No Gate thresholds, findings, service settings or runtime protections change. The new flow reads fixed public HTTPS API endpoints without tokens, rejects redirects, binds the analysis ID to the selected revision and fails on missing, rejected or timed-out results. The legacy authenticated scanner remains accepted only under its existing closed contract.

## Documentation and runtime evidence

This is Framework validation evidence. No connector runtime, performance, stability or production qualification is claimed. Parent documentation and workflow are delivered separately. No private logs or key material are included.

## Checks not run

Hosted current-head CI and the actual Parent master dispatch remain pending. The latter requires the separately adopted Framework contract, official Parent pin update and Parent workflow. No additional host runtime campaign was executed for a validation-contract change.

## Limitations and residual risk

The public project API is an explicit prerequisite. A changed project visibility, missing analysis or unavailable API fails the check. Current public master and dependency pins are unchanged by this Framework patch. Framework integration and official Parent pin adoption remain separate authorized actions.

## Final diff and review status

Nine intended files: validator, fixture, specialist test, two derived metadata files, source-profile language pair and this record pair. Source changes and the exact generated metadata scope were reviewed; whitespace checks pass. Local validation passes as scoped above. Final staged-path checks precede publication; hosted current-head CI remains required for verified delivery. No product pins or MRTS changes.
