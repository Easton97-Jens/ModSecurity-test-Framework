# lighttpd-Testartefakte

[English](README.md)

## Voraussetzungen der gepatchten Artefaktübergabe prüfen

Der separate Helfer prüft einen nativen gepatchten Build vor einer künftigen geschützten Übergabe:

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

Vollständige kleingeschriebene Git-Revisionen und einen unabhängig ausgewählten SDK-SHA-256 angeben. Quellargumente müssen ihre sauberen Repositorywurzeln benennen; die Framework-Revision muss zum Parent-Gitlink passen. Der Helfer validiert native Core-/Host-Manifeste, aktuellen Versions-/Patch- und H1-Abbruchvertrag, Pfade und Digests von bereitgestelltem Core/Modul/Proxy sowie die ausgewählte SDK-Bibliothek. Pfade lehnen Symlinks, Hardlinks, Sonderdateien und unsichere Schreibrechte ab. Das Ausgabe-Elternverzeichnis muss dem Aufrufer gehören, Modus `0700` haben und außerhalb der Quell-/Build-/SDK-Wurzeln liegen; die Ausgabedatei muss neu sein.

Das JSON setzt `diagnostic_only=true`; `canonical_qualification`, `host_started`, `immutable_seal_verified`, `independent_live_rules_provenance` und `runtime_eligible` sind sämtlich false. Dateien bleiben durch ihren Eigentümer veränderbar. Für den echten Lifecycle-Lauf werden weiterhin eine geschützte Übergabe ausführbarer Build-/SDK-Artefakte samt unveränderlichem Seal, ein zulässiger privater Namespace, unabhängige Live-Regelprovenienz und ein geschützter Runtime-Beleg benötigt. Dieser Helfer erteilt keine Runtime-Zulassung und erfasst keine P1–P4-Hostevidenz.
