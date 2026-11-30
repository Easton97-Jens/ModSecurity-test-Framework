# Change Record: 20261129-04-traefik-mrc1-common-api-harness

[Deutsch](20261129-04-traefik-mrc1-common-api-harness.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-04-traefik-mrc1-common-api-harness |
| Date (UTC) | 2026-11-29 |
| Base revision | `8ab5c458d85ed8747b23c9dff3c37b544a538d29` |

## Motivation and problem statement

The external Parent Common authorization entry point now initializes runtime/integration/profile before its config-check branch and passes the admitted runtime to `serve_authorization`. The MRC1 admission C harness still supplied the earlier two-argument stub and lacked the integration setter, so it failed compilation before reaching its admission assertions.

## Affected components and security boundaries

Only the reusable Framework MRC1 admission fixture, its generated archive binding, and this record pair change. The external Parent input is `c0b10f2c8a62a4f87fb7ca4e337648ca25bfe6b0`, incorporating Parent master `708fe91b9f2ae0a46ad7a21a8909432602a46025`. Parent product sources and gitlink are not modified by this Framework change. MRTS remains read-only.

## Acceptance criteria

The extracted current Common/Traefik functions must compile under C17 with `-Wall -Wextra -Werror`. Off/Safe must admit, Strict must reject before listeners, the shared registry must retain its Strict capability, runtime cleanup must occur, and invalid configuration must retain the fixed expected stderr. The service stub must consume the admitted runtime with one integration setup.

## Alternatives considered

Keeping the obsolete C signature prevents every runtime assertion. Compiling without warnings or dropping the Common entry point would reduce coverage. Update the fixture to the current API and keep the production function extraction and admission assertions.

## Implementation decision

Add the integration-mode stub with runtime/mode assertions and a setup counter. Change `serve_authorization` to receive the already admitted runtime, assert one integration setup and release that runtime. Make the invalid-config stub safe when the production entry point passes a NULL diagnostic buffer. Preserve all original listener, profile, registry, cleanup and stderr checks. The setup counter allows Strict rejection either at route preflight or at Common profile admission, while requiring exactly one setup for successful modes.

## Changed files and tests

`connector_suite/adapters/traefik/tests/test_mrc1_strict_admission.py`; `reports/audits/change-records/20261129-04-traefik-mrc1-common-api-harness.md` and `reports/audits/change-records/20261129-04-traefik-mrc1-common-api-harness.de.md`. `connector_suite/reports/testing/test-selection-archive.generated.json` was refreshed through `connector_suite/modsecurity_connector_ci/tools/update-test-archive.py`: only the changed fixture source hash is updated. Inventory selection, case counts and host runners remain the same.

## Commands and results

Commands ran through RTK with the existing task-owned Framework interpreter, explicit `PYTHONPATH`, `TEST_ROOT`, `CONNECTOR_ROOT`, revisions, `ON_DEMAND_TESTS=1` and private external `TMPDIR`. The admission test passed (12 mode/serve/provenance combinations plus invalid configuration). The 17 Common security/worker tests passed. The unmodified base fixture had failed C compilation; two development-only counter expectations were corrected for the existing alternative Strict rejection paths before the final PASS. Archive check reports agreement with inventory and source definitions; inventory check reports `INVENTORY_BINDINGS_VERIFIED`. The focused harness passed again against external Parent `dfe1f1de8923e189725ba79929c29b16559bd9df`. Record structure, the Framework-native bilingual checker (508 tracked pairs), links, repository paths and diff checks passed. An initial use of the Parent-specific bilingual checker against the Framework root produced unrelated contract mismatches; Framework-native checks are the applicable evidence.

```sh
python -B connector_suite/adapters/traefik/tests/test_mrc1_strict_admission.py
python -B -m unittest modsecurity_connector_tests.test_http_authorization_service_security_contract modsecurity_connector_tests.test_http_authorization_service_worker_contract -v
python -B connector_suite/modsecurity_connector_ci/tools/update-test-archive.py
python -B connector_suite/modsecurity_connector_ci/tools/update-test-archive.py --check
python -B connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py --check
python -B ci/checks/documentation/check-change-records.py
python -B ci/checks/documentation/check-variable-documentation.py
python -B ci/checks/documentation/check-doc-links.py
git diff --check
```

## Security impact

This fixture change restores validation execution and retains strict compiler warnings. It changes no authentication, authorization, protocol handling, isolation or production runtime behavior. Invalid-config text remains tested as an exact fixed diagnostic, and the NULL diagnostic path no longer writes through an absent buffer in the stub.

## Documentation and runtime evidence

This paired record documents the fixture/API compatibility fix. It produces compiled admission evidence only; no new real-host or canonical lifecycle qualification or capability promotion follows.

## Checks not run

No local Sonar command or hook ran because the user suspended them. Framework [PR #211](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/211) was published. Its head `f5e58fb` failed hosted lint because the specialist archive still held the earlier fixture hash. This generator-based follow-up needs new hosted checks and SonarCloud gates after publication. No Parent or MRTS delivery action is included.

## Limitations and residual risk

The harness is bound to the current external Parent API. Future API changes require fixture maintenance. Stub-based admission tests do not replace actual listener or connector host validation.

## Final diff and review status

The test diff and paired record were published in Framework PR #211. The missing generated archive binding was refreshed and checked locally; the current PR head requires new hosted checks and any Framework master integration remains separate pending work. Parent gitlink disposition is update_required through its separately authorized change.

A normal base merge integrates Framework master `8ab5c458d85ed8747b23c9dff3c37b544a538d29` (Apache First-Byte PR #207). The archive was regenerated from merged sources and preserves the complete master structure, including the Apache First-Byte test row, with only the Traefik fixture digest differing from master. Current-head hosted checks remain required after publication.

A subsequent normal merge integrates Framework master `9251476135fe2c25d8a15d69d180a6ed9776a864` (Connector CLI and Lighttpd fixture PR #210). Native archive regeneration preserves its inventory hash and new specialist definitions plus the current Traefik fixture digest. Relevant Native-H2/MRC1/MSC2 Framework receipt source hashes remain byte-identical; receipts retain their original Framework revision. Focused admission/Common checks use external Parent `900ca9e5d14d92bfb3fb6b4d92d041597d576094`. New hosted checks remain required.
