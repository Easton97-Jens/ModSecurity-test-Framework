# Testartefakte des Stock-Sidecars

[English](README.md)

Der Connector baut das produktive Sidecar und dessen geschlossenes Schema-2-`stock-sidecar-artifact.manifest`. Er baut oder verteilt den Runtime-Begin-Smoke nicht.

Diesen ausgewählten Test über das Framework bauen: mit `ON_DEMAND_TESTS=1`, explizitem `TEST_ROOT`, `CONNECTOR_ROOT`, `CONNECTOR_REVISION`, `CONNECTOR_TEST_PROFILE` sowie absoluten Pfaden für `MODSECURITY_INCLUDE_DIR` / `MODSECURITY_LIB_DIR`:

```sh
python -P -m connector_suite.adapters.lighttpd.build.build_runtime_begin_smoke \
  --sidecar-binary /external/product/lighttpd-stock-sidecar \
  --output-root /external/private-test-output
```

Den Framework-Interpreter mit dessen Source-`PYTHONPATH` (`TEST_ROOT:TEST_ROOT/connector_suite`) sowie `PYTHONSAFEPATH=1` und `PYTHONNOUSERSITE=1` verwenden. Das Ausgabeverzeichnis muss bereits außerhalb beider Checkouts existieren und ausschließlich dem aufrufenden Benutzer zugänglich sein.

Der Befehl gibt einen separaten Testmanifest-Pfad aus. Diesen als `STOCK_SIDECAR_TEST_MANIFEST` an den Real-Backend-Harness oder die Sidecar-Loopback-Tests übergeben. Das Manifest bindet Framework-Revision, Smoke-Quell- und Binärhash sowie Produktmanifest-Digest. Der Build prüft außerdem, dass aktuelle Produkteingaben und ModSecurity-Bibliothek zum Produktbeleg passen und sich während der Kompilierung nicht ändern. Der Real-Backend-Harness prüft beide Manifeste und verlangt weiterhin die unabhängige Artefakt-Attestierung des Betreibers.

Ein Testbuild ist kein Stock-lighttpd-Hostnachweis. Nach Änderungen an aufgezeichneten Revisionen oder Produktquellen beide Manifeste neu bauen; alte Schema-1-Produktmanifeste werden abgelehnt.

## Unabhängige Stock-Artefaktprüfung vorbereiten

Nach dem Build von produktivem Sidecar und Framework-Smoke das Prüfmaterial für den unabhängigen Betreiber exportieren:

```sh
ON_DEMAND_TESTS=1 python -P -m connector_suite.adapters.lighttpd.build.prepare_stock_artifact_review \
  --sidecar-binary /external/product/lighttpd-stock-sidecar \
  --stock-binary /external/stock/bin/lighttpd \
  --stock-module-dir /external/stock/modules \
  --test-manifest /external/private-test-output/stock-sidecar-test-artifact.manifest \
  --sdk-library /external/sdk/lib/libmodsecurity.so.3.0.17 \
  --output-root /external/private-review/selected-tuple/stock-review
```

Denselben Framework-Interpreter und dieselbe reine Source-Umgebung verwenden, mit explizitem `CONNECTOR_ROOT`, `CONNECTOR_REVISION`, `TEST_ROOT` und `FRAMEWORK_REVISION`. Beide Checkouts müssen sauber sein; der Parent-Gitlink muss diese Framework-Revision auswählen. Den tatsächlich vom Smoke-Build ausgegebenen Testmanifest-Pfad und die aufgelöste SDK-Bibliotheksdatei des Produktbuilds angeben. Stock-Host und Module benötigen ihre vorhandene native Quell-/Binärprovenienz.

Die Ausgabe muss ein neues absolutes Verzeichnis außerhalb beider Quellcheckouts und aller ausgewählten Artefaktwurzeln sein; sein vorhandenes Elternverzeichnis muss ausschließlich dem Aufrufer zugänglich sein. Eingabepfade lehnen Symlinks, unsichere beschreibbare Vorfahren und Hardlink-Aliase ab. Der Exporter prüft native Manifeste, Quell- und SDK-Digests, Stock-Modul-/Staticfile-Linkage und das ausgewählte saubere Revisionspaar. Er startet keinen Host.
Der letzte Name des Ausgabeverzeichnisses muss `stock-review` sein. Der Aufrufer wählt das vorhandene private Elternverzeichnis; der Exporter besitzt den festen Kindnamen und schreibt feste Paketdateinamen über Verzeichnisdeskriptoren ohne Symlink-Verfolgung. Für einen neuen Versuch ein neues privates Elternverzeichnis wählen.

Das Paket enthält `review.json`, `checksums.json`, `README.md` und den abschließend geschriebenen Marker `complete.json`. `verify_review_package()` verwirft fehlende Marker, veränderte Dokument-Digests und widersprüchliche Abnahmeangaben. Ein unterbrochenes Paket verwerfen und in ein neues Verzeichnis exportieren. Das JSON beschreibt die fünfzehn erwarteten Felder; ein unabhängiger Betreiber muss die Artefakte prüfen und seine eigene externe Attestierungsdatei außerhalb von Stock-Host-, Sidecar- und Runtime-Wurzeln bereitstellen. Das Prüfmaterial kann nicht als diese Attestierung übergeben werden. Nach Änderungen an Quellen, Revisionen, SDK oder Artefakten neu erzeugen.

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
