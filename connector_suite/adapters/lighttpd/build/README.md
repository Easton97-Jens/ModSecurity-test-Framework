# lighttpd test artifacts

[Deutsch](README.de.md)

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
