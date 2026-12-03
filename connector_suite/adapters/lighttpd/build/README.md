# Stock-sidecar test artifacts

[Deutsch](README.de.md)

The Connector builds the product sidecar and its closed schema-2 `stock-sidecar-artifact.manifest`. It does not build or distribute the runtime-begin smoke.

Build that selected test through the Framework, with `ON_DEMAND_TESTS=1`, explicit `TEST_ROOT`, `CONNECTOR_ROOT`, `CONNECTOR_REVISION`, `CONNECTOR_TEST_PROFILE`, and absolute `MODSECURITY_INCLUDE_DIR` / `MODSECURITY_LIB_DIR`:

```sh
python -P -m connector_suite.adapters.lighttpd.build.build_runtime_begin_smoke \
  --sidecar-binary /external/product/lighttpd-stock-sidecar \
  --output-root /external/private-test-output
```

Use the Framework interpreter and its source-only `PYTHONPATH` (`TEST_ROOT:TEST_ROOT/connector_suite`), with `PYTHONSAFEPATH=1` and `PYTHONNOUSERSITE=1`. The output root must already exist outside both checkouts and be private to the invoking user.

The command prints a separate test-manifest path. Pass it as `STOCK_SIDECAR_TEST_MANIFEST` to the real-backend harness or sidecar loopback tests. This manifest binds the Framework revision, smoke source and binary hashes, and product-manifest digest. Compilation also checks that current product inputs and the ModSecurity library match the product receipt and remain unchanged during compilation. The real-backend harness verifies both manifests and still requires the independent operator artifact attestation.

A test build is not Stock-lighttpd host evidence. Rebuild both manifests after changing the recorded revisions or product sources; old schema-1 product manifests are rejected.

## Prepare independent Stock artifact review

After building the product sidecar and Framework smoke, export review material for the independent operator:

```sh
ON_DEMAND_TESTS=1 python -P -m connector_suite.adapters.lighttpd.build.prepare_stock_artifact_review \
  --sidecar-binary /external/product/lighttpd-stock-sidecar \
  --stock-binary /external/stock/bin/lighttpd \
  --stock-module-dir /external/stock/modules \
  --test-manifest /external/private-test-output/stock-sidecar-test-artifact.manifest \
  --sdk-library /external/sdk/lib/libmodsecurity.so.3.0.17 \
  --output-root /external/private-review/selected-tuple/stock-review
```

Use the same Framework interpreter and source-only environment, explicit `CONNECTOR_ROOT`, `CONNECTOR_REVISION`, `TEST_ROOT` and `FRAMEWORK_REVISION`. Both checkouts must be clean, and the Parent gitlink must select that Framework revision. Supply the actual test-manifest path printed by the smoke build and the resolved SDK library file used by the product build. The Stock host and modules require their existing native source/binary provenance.

The output must be a new absolute directory outside both source checkouts and all selected artifact roots; its existing parent must be private to the caller. Input paths reject symlinks, unsafe writable ancestry and hardlink aliases. The exporter checks native manifests, source and SDK digests, Stock module/staticfile linkage and the selected clean revision pair. It starts no host.
The output directory's final name must be `stock-review`. The caller chooses its existing private parent; the exporter owns the fixed child name and writes fixed package filenames through no-follow directory descriptors. For a retry, choose a new private parent.

The package contains `review.json`, `checksums.json`, `README.md` and the final `complete.json` marker. `verify_review_package()` rejects missing markers, changed document digests and inconsistent qualification claims. Discard an interrupted package and export into a new directory. The JSON describes the fifteen expected fields; an independent operator must examine the artifacts and supply their own external attestation file outside the Stock host, Sidecar and runtime roots. Review material cannot be supplied as that attestation. Regenerate it when sources, revisions, SDK or artifacts change.

## Inspect patched artifact handoff prerequisites

The separate helper checks a native patched build before a future protected handoff:

```sh
python -P -m connector_suite.modsecurity_connector_ci.runtime.lifecycle.prepare_patched_artifact_handoff \
  --connector-root /external/connector \
  --framework-root /external/framework \
  --parent-revision "$CONNECTOR_REVISION" \
  --framework-revision "$FRAMEWORK_REVISION" \
  --patched-root /external/patched-build \
  --sdk-library /external/sdk/lib/libmodsecurity.so.3.0.17 \
  --sdk-sha256 "$SDK_SHA256" \
  --output /external/private-handoff/selected-tuple.json
```

Supply full lowercase Git revisions and an independently selected SDK SHA-256. Source arguments must name their clean repository roots, and the Framework revision must match the Parent gitlink. The helper validates the native core/host manifests, current version/patch and H1 abort contract, staged core/module/proxy paths and digests, and the selected SDK library. Paths reject symlinks, hardlinks, special files and unsafe write permissions. The output parent must be caller-owned mode `0700`, outside the source/build/SDK roots; the output file must be new.

The JSON records `diagnostic_only=true`, with `canonical_qualification`, `host_started`, `immutable_seal_verified`, `independent_live_rules_provenance` and `runtime_eligible` all false. Files remain mutable by their owner. A protected executable build/SDK handoff and immutable seal, permitted private namespace, independent live-rule provenance and protected runtime receipt are still required for the real lifecycle run. This helper grants no runtime admission and collects no P1–P4 host evidence.
