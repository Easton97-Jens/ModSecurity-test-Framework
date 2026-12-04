# Document the response-companion runtime keys

**Language** | [Deutsch](CR-20261204-b5-response-companion-keys.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261204-b5-response-companion-keys |
| UTC date | 2026-12-04 |
| Framework base revision | `6cdc21b25e06a3850e65b970afb3a2330d952e59` |

## Motivation and problem statement

Review item B5 makes the Parent's response-companion registry configurable. Three new keys in the Common Runtime `key=value` file select the limits and the TTL: `response_companion_pending_limit`, `response_companion_total_limit` and `response_companion_ttl`. The Envoy ext_authz and Traefik ForwardAuth services read them.

`connector_config_reference.py` derives the documented Common Runtime keys from the parser's `strcmp(key, ...)` branches. It fails if the parser has a key that `COMMON_DETAILS` lacks, and the reverse. Without this change the Parent pull request cannot pass `check-connector-config-reference`. Adding the keys alone would fail the current Parent `master`, which does not parse them yet.

## Affected components and security boundaries

The change touches the documentation renderer and its on-demand test module only. It changes no product code, harness, workflow or runtime evidence.

## Acceptance criteria

- With a Parent that parses the three keys, the reference documents all three in English and German, with defaults 64, 128 and 30000. Each default and bound is checked against its header constant.
- With a Parent that parses none of them, such as the current `master`, the check passes unchanged.
- A parser with only some of the three keys fails as parser/schema drift.
- Header drift in a default, the maximum or a TTL bound fails the check.
- The lighttpd reference does not list the keys; lighttpd has no response companion.

## Alternatives considered

Command-line flags on the two services would avoid a Common key. Both services, however, take their whole configuration from the Common Runtime file through `--config`. A plain optional key set would allow one key without the others; the group rule rejects that.

## Implementation decision

- `COMMON_DETAILS`, `COMMON_OPTION_OVERRIDES` and `GERMAN_TEXT` gain the three keys. Their defaults name `common/runtime/msconnector_runtime.h`.
- `COMMON_KEY_GROUPS_INTRODUCED_TOGETHER` holds keys that a Parent parser introduces together. A whole group may be absent; a partial group is drift.
- `assert_response_companion_constants` checks the header constants whenever the parser accepts the keys. `_assert_documented_defaults` checks the three defaults when they are present.
- `connector_runtime_keys("lighttpd")` leaves out the response-companion keys.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`
- `connector_suite/modsecurity_connector_tests/test_connector_config_reference.py`: three new cases (group rule, rows and German rendering, header drift); on demand like the rest of the module.
- `connector_suite/reports/testing/test-selection-archive.generated.json`: regenerated.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `ON_DEMAND_TESTS=1 python -P -m unittest modsecurity_connector_tests.test_connector_config_reference` against the B5 Parent branch | 0 | 10 tests OK | `b5cfg` |
| Same, against a Parent at `master` `017ba7ff` without the keys | 0 | 10 tests OK | `b5cfg` |
| Parent `generate-connector-config-reference.py`, then `make check-connector-config-reference` on the B5 Parent branch | 0 | PASS, `common=24` | `b5cfg` |
| `check-connector-config-reference.py` against the Parent without the keys | 0 | PASS, `common=21` | `b5cfg` |
| `update-inventory-bindings.py --check` | 0 | `INVENTORY_BINDINGS_VERIFIED` | n/a |
| `update-test-archive.py --check` after regeneration | 0 | archive matches | n/a |
| Sonar follow-up (after the merge of #236): the same unit tests against both Parents, both reference checks, `update-inventory-bindings.py --check`, `update-test-archive.py --check` | 0 | 10 tests OK each; PASS with `common=24` and `common=21`; archive matches | `b5sonar` |

SonarQube Cloud reported two findings on #236 after it was merged: python:S1192
for the literal `positive decimal count` (now `VALUE_TYPE_POSITIVE_DECIMAL_COUNT`)
and python:S5906 for an `assertTrue(a <= b)` in the new test (now
`assertLessEqual`). The follow-up pull request changes no rendered text.

## Security impact

None at runtime. The check now also guards the bounds that the Parent documents for the new keys: a changed cap, default or TTL bound fails it.

## Documentation and runtime evidence

The Parent pull request regenerates `examples/common/common-connector-configuration(.de).md` and `reports/connector-configuration-inventory.json` with this renderer. Runtime evidence for the registry is the Parent unit test `common/tests/runtime_companion_capacity_test.c`.

## Checks not run

Host runtime runs: the renderer reads source text only.

## Limitations and residual risk

The group rule is transitional. Once the Parent pin parses the keys, a later change can remove the group so that an absent key fails again.

## Final diff and review status

Review the renderer, its three new test cases and the archive digest together.
