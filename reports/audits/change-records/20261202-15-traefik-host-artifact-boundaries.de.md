# Änderungsnachweis

**Sprache:** Deutsch | [English](20261202-15-traefik-host-artifact-boundaries.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | 20261202-15-traefik-host-artifact-boundaries |
| UTC date | 2026-12-02 |
| Framework base revision | 23ff4cfc9ed124fefda80bc98ccf52cfcaa0c4f9 |
| Issue or pull request | [Framework #222](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/222) |

## Motivation und Problemstellung

Zwei Wiederholungen auf dem finalen Head zeigten verbleibende Grenzen der Evidenzerzeugung. Der klassische MRC1-H1-Lauf `chat07-mrc1-h1-20261202h` auf Parent `5f7af932df89d434904c1c812d1901a165b9db01` / Framework `23ff4cfc9ed124fefda80bc98ccf52cfcaa0c4f9` erreichte acht echte diagnostische Hostrequests. Sein ausgewähltes Quellprofil bestand alle sechs Fälle, das kanonische Ergebnis blieb jedoch FAIL, weil kein First-Byte-Artefakt des echten Hosts erzeugt wurde. Der generische synthetische Fallback durfte diesen Hostclaim korrekt nicht promovieren. Source-PASS belegte daher keine kanonische Abnahme.

Der separate H1-CRS-c-Versuch endete vor Hostausführung mit Exit 2, weil sein wirksamer Regelwrapper außerhalb der vorbereiteten Roots lag. Sein 32-Dateien-CRS-Abschluss und die Präambel hatten bestanden; diese Vorbereitungsergebnisse belegten keinen CRS-Hostfall. Exakte bewahrte Versuche und Belege liegen unter dem externen Runroot `t07-resume-20261202`.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Erzeugung klassischer Traefik-MRC1-First-Byte-Evidenz, deren kontrollierter Diagnoseupstream und das H1-CRS-Regelwrapper-Staging. Parent-Produktquelle und Gitlink liegen außerhalb dieses Implementierungsumfangs; MRTS bleibt read-only. Echte Hostevidenz, Freshness, private Roots, Pfadbegrenzung und kanonische Promotion bleiben unabhängig wirksam.

## Akzeptanzkriterien

Der MRC1-Hostpfad muss tatsächliche First-Byte-/Barrierebeobachtungen mit Echt-Host-Identität erzeugen und an ausgewählten Run und Sentineltransaktion binden. Synthetische Fallbackdaten dürfen weiterhin keine Promotion erhalten. Die vollständige Response muss größer als der erfasste erste Upstreamchunk sein. Der CRS-Wrapper muss innerhalb der vorbereiteten und verifizierten Invocation-Roots gestagt werden; normale Freshness-, Eigentums-, Pfad- und Provenienzprüfungen bleiben erhalten. Fehlende, unpassende oder synthetische Hostevidenz muss PASS weiterhin verhindern. Fokussierte Positiv-/Negativprüfungen und frische kanonische Wiederholungen sind getrennte Anforderungen.

## Untersuchte Alternativen

Generische Fallbackdaten als Echt-Host-Evidenz auszuweisen, First-Byte-Anforderungen zu überspringen, einen Wrapper außerhalb der Roots zu akzeptieren oder Vorbereitungsdaten vor Hoststart in Host-PASS umzudeuten würde den Evidenzvertrag schwächen. Diese Alternativen wurden verworfen. Die Include-Rootprüfungen breit zu lockern oder die gesamte Response zu puffern war für diese Producer-/Stagingfixes unnötig.

## Implementierungsentscheidung

PR-Branchcommit `b8ec9e34` legt den Traefik-CRS-Engine-Regelwrapper im vorbereiteten CRS-Buildverzeichnis ab; andere Connectorpfade behalten ihre vorhandene Ablage. Die Begrenzung des Includeabschlusses bleibt wirksam.

Commit `db8350ca` erfasst die tatsächliche kontrollierte Upstreampause vor EOS-Freigabe, verbindet die Run-/Transaktionsbarriere mit abgeschlossenem nativem P4-Sentinel und finalen Zählern und veröffentlicht das feste First-Byte-Artefakt erst nach erfolgreichem Hostcleanup. Die Ausgabe muss unter dem vertrauenswürdigen Modus0700-Root frisch sein und wird exklusiv mit No-follow-Semantik angelegt. Fehler lassen das Quellergebnis scheitern, statt einen Hostbeleg zu erfinden.

Folgefix `6bb12898` erfasst die erste Upstreampräfixgröße statt der ein Byte großen Clientprobe, verlangt einen positiven ganzzahligen Chunk und eine strikt größere finale Response und ergänzt einen Negativfall für übergroße Präfixe. Der native Generatorcommit `6589aaaa` erneuerte danach zwei Quelldigestbindungen und das generierte Archiv im Integrationszweig. Dieser Dokumentationszweig basiert auf 6bb12898; Root integriert diese Dokumentation nach dem Generatorcommit. Diese Implementierungscommits ersetzen keine frischen Hostwiederholungen.

## Geänderte Dateien und Tests

`connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-with-crs-no-mrts.sh` und seine Runtime-Regressionstests prüfen die CRS-Wrapperablage. `connector_suite/adapters/traefik/scripts/runtime_smoke.py`, MRC1-First-Byte-Tests und Diagnose-/Provenienztests prüfen die tatsächliche Barriere, finale Sentinel-/Zählerkorrelation, sichere Artefaktausgabe und den First-Chunk-Vertrag. Gepaarte Records 14/15 und beide Indizes dokumentieren exakte Beobachtungen und Grenzen.

## Befehle und Ergebnisse

Vor diesen Fixes beobachtet: MRC1-h Source-PASS für sechs ausgewählte Fälle aus acht echten diagnostischen Hostrequests, kanonisches FAIL und `full_matrix_ready=false`; Belege bleiben extern unter `t07-resume-20261202/canonical-mrc1-final-head/`. CRS-c: Exit 2 vor Hoststart; 32-Dateien-CRS-Abschluss/Präambel bestanden.

Die isolierte Fixvalidierung meldete 83/83 fokussierte CRS-Runtimetests und 49/49 fokussierte MRC1-Tests bestanden. Das sind getrennte Vertragstestläufe, keine Hostabnahme. Dieser Dokumentationstask bestand nativ `make check-documentation test-change-record-contract`: Links, 390 Sprachpaare, 2333 Pfadreferenzen und Change-Record-Prüfungen sowie alle vier Change-Record-Vertragstests bestanden. `git diff --check` bestand. Die terminalen Ergebnisse liegen im externen Record15-Dokumentationsplan. Der native Generatorrefresh und dessen Prüfungen gehören zur Root-Integration.

## Sicherheitsauswirkung

Die Fixes liefern Evidenz über die vorhandenen Vertrauensgrenzen. Echt-Host-Identität, First-Byte-Kausalität, Begrenzung auf vorbereitete Roots, private Pfadprüfungen und kanonische Gates bleiben erhalten. Eine bestandene Quellstage oder erfolgreiche CRS-Vorbereitung belegt weiterhin nur diese Schicht. Der MRC1-Producer verlangt eine echte Barriere und einen abgeschlossenen nativen Sentinel; kein generischer Fallback wird als Echt-Host-Evidenz umetikettiert. Die CRS-Änderung verschiebt die Producerausgabe innerhalb der erlaubten Grenze, statt diese Grenze zu erweitern.

## Dokumentation und Runtime-Evidenz

Die exakten Native-TLS-H2-Receipts für Parent5f7/Framework23ff bleiben PASS für 22/22 Fälle in elf Aufrufen; MSC2/Traefik-forwardAuth-Composite-TLS-H2 bleibt PASS für 8/8 Fälle mit frischem 182-Quellbuild. Siehe extern `t07-resume-20261202/h2-batch-final-head/summary.json`, `h2-batch-final-head/independent-cleanup.json`, `msc2-final-head/verified-summary.json` und `msc2-final-head/build-receipt.json`. Diese Receipts behalten ihre Quellrevision und validieren keine späteren Quellcommits.

Native-H1-Lauf h auf diesem Paar erreichte kanonisches PASS mit sieben echten Requestfällen und vier abgeleiteten Ergebniskriterien; sein separater Hostruntime-Record bleibt BLOCKED mit `missing_evidence_object`. Native-Kanonik-PASS ist daher keine vollständige Hostruntime-Attestierung. Es wird kein kanonisches MRC1-H1- oder H1-CRS-PASS nach den Fixes behauptet.

## Nicht ausgeführte Prüfungen

Frische MRC1-H1-/CRS-Wiederholungen auf dem integrierten Fixhead und gehostete Framework-PR-Head-CI-/SonarCloud-Ergebnisse stehen aus. Gehostetes Ziel bleiben bestandene aktuelle Head-Gates, null neue offene/bestätigte Issues und null neue Hotspots. Lokale Sonar-CLI/Hooks bleiben gemäß Nutzeranweisung ausgesetzt; ein lokaler Secrets-PASS wird nicht behauptet. Dieser Dokumentationstask führt keinen Host oder Scanner aus.

## Einschränkungen und Restrisiko

Kanonische MRC1-First-Byte- und H1-CRS-Hostketten bleiben bis zu bestandenen Wiederholungen und Validatoren unvollständig. Native-h-Hostruntime-Attestierung bleibt separat und BLOCKED. Vollständige Matrixabdeckung, H1-CRS-Attestierung, direkter terminaler RELEASE-/FINISH-ACK und Produktionsreife bleiben eigene Evidenzanforderungen. Das ausgewählte forwardAuth-H2-Profil ist MSC2 Composite; daraus folgt keine klassische MRC1-H2-Fähigkeit. Progressives Native-Streaming braucht für P4-Deny vor Commit weiterhin einen tatsächlich unterstützten Holdbackpfad; diese Fixes führen keine Vollresponsepufferung ein.

## Finaler Diff- und Review-Status

Begrenzte gepaarte Dokumentation erfasst die integrierten Codefixes und ihre fokussierten Tests, ohne Hosterfolg nach den Fixes zu erfinden. Root muss vor Lieferung finale generierte Bindungen, Wiederholungsbelege und gehostete Gates abgleichen. Dieser Task committet nur Records 14/15 und beide Indizes; er führt weder Remoteupdate noch Parent-Gitlinkänderung oder Merge aus.
