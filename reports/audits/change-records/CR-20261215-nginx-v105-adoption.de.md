# Change Record: CR-20261215-nginx-v105-adoption

**Sprache:** [English](CR-20261215-nginx-v105-adoption.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261215-nginx-v105-adoption |
| UTC | 2026-12-15 |
| Framework-Basis | `f6db24d6ff9a0dfcc0206f6f6682a733b0fb48d6` |

## Motivation und Umfang

Parent-[PR #568](https://github.com/Easton97-Jens/ModSecurity-conector/pull/568)
übernimmt selektiv Upstream-NGINX v1.0.5. Die bisher gepinnte Prüfung wies neun
geprüfte statische Strukturverträge zurück. Diese reine Framework-Änderung
akzeptiert die bisherige und neue geprüfte Parent-Form, ohne die alten
Prüfungen aufzugeben oder beliebigen Kontrollfluss zuzulassen. Nativer
Connector-Code, CI-Workflows, Case-Inventar, MRTS und Parent-Gitlink bleiben
unverändert.

## Akzeptanzkriterien und Implementierung

- Bisherige Common-Mapper-Validierung, Raw-Sink-Ownership,
  Precommit-Zulassung, Grenzen und Fail-closed-Pfade erhalten.
- Nur die geprüften Ablehnungen fehlender Methoden/URI und Main-/Subrequest-
  Header-Guards, synthetische/gelöschte Header-Traversierung und Encoding-
  Helferformen zulassen. Encoding-Header und Coding-Literale sowie Tokens prüfen.
- Kodierte Speicher-/Dateibereiche ohne nativen Append und falsche Completion
  beobachten; normale validierte Speicher-/Dateiauslieferung erhalten. Main-EOS
  und wartende Ersatzantworten für den neuen Precommit-Pfad erfordern.
- Makro-Ersetzungen neuer sicherheitsrelevanter Helfer-/Feldnamen ablehnen.
- Die zuvor akzeptierte Legacy-Form erhalten und veränderte neue Pfade in
  isolierten synthetischen Repository-Fixtures negativ prüfen.

## Geänderte Dateien

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`
- Dieses EN/DE-Change-Record-Paar.

## Verifikation und Einschränkungen

Die bisher gepinnte Prüfung bestand gegen den alten Parent und reproduzierte
neun Fehler gegen den Quellstand von PR #568. Die geänderte Prüfung bestand
gegen beide materialisierten Parent-Quellstände. Die neue synthetische
v1.0.5-Variante und negativen Mutationstests bestanden gegen den alten und
neuen Parent. Je fünf ausgewählte unittest-Methoden bestanden (inklusive neun
v1.0.5-Mutations-Subtests, Legacy-Direktpfad, Location-Traversierungsvarianten
und Precommit-Streaming-Guard). Beide Quellstände wurden anhand exakter Revisionen abgerufen; die Fixture-
Checkouts sind lokale synthetische Git-Repositories, keine Runtime-Builds.

Kein nativer Host, keine Protokollmatrix, vollständige Framework-CI, lokales
RTK oder lokale Sonar-Analyse werden beansprucht. Die Workstation-spezifischen
RTK-/Sonar-/Goal-Execution-Werkzeuge fehlen in dieser Umgebung; gehostete
Prüfungen bleiben verpflichtend. Der Framework-PR benötigt seine eigene CI-
und Secrets-Verifikation, anschließend einen separat geprüften Parent-PR
`Update submodules`, bevor der abhängige Parent-PR den neuen Pin übernehmen
kann. Kein Merge ist autorisiert oder erfolgt.
