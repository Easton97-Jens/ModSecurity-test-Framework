# Envoy- und Traefik-Altsubstanz entfernen

**Sprache:** [English](CR-20261222-retire-envoy-traefik.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261222-retire-envoy-traefik |
| Datum (UTC) | 2026-12-22 |
| Basis-Revision | 412e200b6950bdaa5b79e75a641415056f138f17 |

## Motivation und Problemstellung

Der Parent enthält bereits vier native C/C++-Produktpfade. Framework-Adapter, Provisionierung, eingefrorene Quellobjekte und gemeinsame Register verwiesen jedoch weiterhin auf entfernte Envoy-/Traefik-Implementierungen und konnten ihre deklarierte Laufzeit nicht mehr bereitstellen.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene Testadapter, gemeinsame Collector, Schemas, Fall-/Quellinventare, CI-Actions und Dokumentation. Apache, NGINX, HAProxy HTX und gepatchtes lighttpd bleiben Produktpfade. MRTS bleibt unverändert und schreibgeschützt.

## Akzeptanzkriterien

Entfernte Implementierungen und Aufrufe beseitigen; native Kontrollen und begrenzte Standardauswahl erhalten; aktuelle Quellbindungen und Paket-/Definitionskataloge regenerieren; Wiedereinführung entfernter Actions zurückweisen; unabhängig vom Parent-Gitlink ausliefern.

## Untersuchte Alternativen

Tote Adapter zu behalten würde defekte Registrierungen erhalten. Build-, Test- und CI-Infrastruktur pauschal zu löschen würde native Prüfungen entfernen. Deshalb entfallen nur zugehöriger Feature-Code und veraltete Abhängigkeiten; gemeinsame native Mechanik bleibt erhalten.

## Implementierungsentscheidung

358 entfernte Pfade löschen, darunter Go-Adapter, alte Provenienz-/Probe-Helfer, die ausschließlich Traefik betreffende Closure und ausschließlich entfernte eingefrorene Objekte. Gemeinsame Routen werden bereinigt, ohne Ersatzproducer zuzulassen. Der unveränderliche Action-Authority-Snapshot bleibt erhalten; exakt benannte entfernte Quellen müssen fehlen. Die gemeinsame lighttpd-Action behält ihren Baselinehash und erhält einen exakten neuen Digest.

## Geänderte Dateien und Tests

Runtime-/Provisionierungsregister; No-CRS-Collector und Schemas; Paketkatalog; aktives Inventar; native H2-Registry; Source Map; generische Security-Fixtures; aktuelle EN/DE-Anleitungen. 24 obsolete Envoy-Go-Updater-Selektoren mit 48 deklarierten Fällen entfallen, darunter zwei frühere Kernfälle. Die nativen Fallverträge bleiben ausgewählt. Die optionale Nicht-NGINX-H2-Registry enthält nun 31 native Fälle; Registrierung belegt keine Hostausführung.

## Befehle und Ergebnisse

151 gezielte Tests für Runtime-Komponenten, Provenienz, Action-Authority, H2-Registry, öffentliche API und Wartung bestanden. Zuvor bestanden 106 Tests für native Metadaten/Profile/Beobachtungen und 102 Tests für Synchronisierer/Kandidaten/Handoff. Alle 33 ausgewählten Python-Kernausführungen bestanden nach kanonischer Inventarzulassung. Drei Common-C-Tests bestanden jeweils normal und mit ASan+UBSan gegen libModSecurity 3.0.19; der Parser bestand jeweils 31 Fälle. Aktueller Vertragskatalog und exakte Quellbindungswartung bestanden. Die Importbereinigung erhält den vollständigen Nicht-Import-AST. Ruff F401/F821/F822/F823/F841 bestand; der breitere Lintvergleich fand keinen neu eingeführten Hinweis.

Die vollständige Framework-CI-Security-Testsammlung bestand mit 468 Tests. Weitere zehn TLS-/native Konfigurationsprüfungen und 51 Prüfungen für gemeinsame native Runtime-Sicherheit, Handoff und Beispiele bestanden. Die alten Beispielannahmen wurden auf die aktuelle Vier-Routen-Auswahl umgestellt. Der gemeinsame Smoke-Helfer enthält keine Envoy-/Traefik-Startfunktionen mehr. Die Abdeckungsübersicht erhält über ihre native Stempel-API sichtbar den Status veraltet; historische Zahlen werden nicht als neue Ergebnisse ausgegeben.

Drei zusätzliche Active-Pin-Regressionen für abweichende Werte, eingebettete Duplikate und Snapshot-Reentry bestanden mit dem beibehaltenen lighttpd-Pin; sämtliche Ablehnungsassertionen bleiben erhalten.

Die Sonar-Prüfung des aktuellen Heads fand eine leere Bedingung für entfernte Connectoren und zu starke Verschachtelung in der Action-Quellvalidierung. Der generische YAML-Metadatenpfad ist jetzt direkt; ein eigener Helfer erhält sämtliche Ablehnungen für entfernte Quellinhalte, unveränderliche Hashes, Dateien und Symlink-Vorfahren. Drei überflüssige pass-Anweisungen wurden entfernt. Die nativen Runner-Tests erhalten Log-Eingrenzung, Aufzeichnung des tatsächlichen Targets und Protokollprofil-Ablehnung, ohne entfernte Startpfade zu verlangen. Der gemeinsame Regressionslauf schloss 110 Tests erfolgreich ab, davon drei bestehende Trust-Boundary-Skips. Das aktuelle Vertragsarchiv wurde über seine native API regeneriert; der Lintvergleich enthält keinen neuen Hinweis.

## Sicherheitsauswirkung

Native Validierung, Provenienz, Payload-Redaktion, Worker-/Pfad-Authority, Pflichtbelege, Testgrenzen, Compilerwarnungen und CI-Gates bleiben wirksam. Der unveränderliche Action-Lock bleibt bytegleich erhalten. Nur die beiden exakt registrierten entfernten Quellen dürfen fehlen; wiedereingeführte Dateien oder Symlinks werden zurückgewiesen.

Die zwei bestehenden historischen Record-Links auf die entfernte Traefik-Anleitung zeigen jetzt auf deren unveränderte Originale im Commit 412e200b. Historische Aussagen und Testzahlen bleiben unverändert; es wird kein zusätzlicher Bericht angelegt.

## Dokumentation und Runtime-Evidenz

Aktuelle gepaarte Anleitungen beschreiben native Pfade und entfernen alte Aufrufe. Der externe Lauf c-only-latest-lib.gKIPdB enthält Quell-/SDK-/Build-/Runtime-Nachweise. Die Produktprüfung verwendete die offizielle libModSecurity-Revision 3e7c72a5da28805b9b39b1f08da86eebe4b48aa1 (3.0.19) und gepinnte Framework 412e200b-Harnesse: Apache 2.4.66 und NGINX 1.31.11 Allow/P1/P2; HAProxy 3.2.28 HTX kompakt P1-P4/Safe; gepatchtes lighttpd 1.4.85 eigenständig P1 Allow/Block. Die tatsächliche dynamische Bibliotheksauflösung wurde jeweils geprüft.

## Nicht ausgeführte Prüfungen

Keine vollständige CRS-, H2/H3-, historische I12- oder lighttpd-P2-P4-Kampagne. Dafür sind gesonderte Host-/Protokollnachweise erforderlich. Historische Berichte und Migrationsmetadaten bleiben historische Daten und keine frischen Laufzeitbelege.

## Einschränkungen und Restrisiko

Der neue Framework-Bereinigungscode besitzt gezielte Offline-/Unit-Validierung; der Live-Traffic mit aktueller Bibliothek nutzte die zuvor gepinnten Harnesse. Eine endgültige commitgebundene Parent-/Framework-Kombination benötigt den separaten Integrations-/Pin-Workflow. Parent-Voraussetzung PR #582 entfernt obsolete Synchronisierer-Anforderungen. Dieser PR enthält weder Framework-Merge noch Parent-Gitlink-Änderung. Die zusätzliche Versionsprüfung ist rein lesend und verändert keine Abhängigkeitspins.

## Finaler Diff- und Review-Status

Geprüft wurden ausschließlich entfernte Ownership-Pfade, erhaltene native Kontrollen, exakte Action-Authority, generierte Kataloge und die erfassten Löschungen. Auslieferung als Themen-PR; CI und Quality Gate des aktuellen Heads sind vor einer gesondert autorisierten Integration erforderlich.
