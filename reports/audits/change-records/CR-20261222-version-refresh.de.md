# Aktualisierung der Komponenten-, Action- und Tool-Versionen

**Sprache:** [English](CR-20261222-version-refresh.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261222-version-refresh |
| Datum (UTC) | 2026-12-22 |
| Framework-Basisrevision | 412e200b |

## Motivation und Problemstellung

Mehrere gepinnte Komponenten, GitHub Actions und Security-Tools lagen hinter
ihren aktuellen geprüften Releases. Der geplante Wartungs-Workflow erneuerte sie
nicht: `ci/tools/sync-canonical-workflow-pins.py` konnte
`modsecurity_test_framework` nicht importieren, wenn der Workflow es als Skript
ausführte. Dadurch endete der gesamte Versionsplan als `fatal`.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft die kanonischen Pins in `ci/lib/common.sh`, Lock und
Manifest der Komponenten, das Lock der Security-Tools, sieben Workflows, die
CRS-Vertragsansichten sowie den generierten Digest der aktiven Fälle und das
Auswahlarchiv. Jeder Pin bleibt eine exakte Version mit Commit oder
SHA-256-Digest. Keine Prüfung, Berechtigung oder Vertrauensgrenze wird gelockert.

## Akzeptanzkriterien

- Die Pin-Synchronisierung läuft aus jedem Arbeitsverzeichnis.
- Der Wartungs-Resolver akzeptiert den vollständigen Kandidaten einschließlich
  der heruntergeladenen Tool-Assets.
- Alle Prüfungen für Pins, Locks, Workflows, CRS, Dokumentation und Change
  Records bestehen.
- Die Testgruppen melden keinen Fehler, den die Basisrevision nicht auch meldet.

## Untersuchte Alternativen

Einzelne Pins von Hand zu ändern wurde verworfen, weil sich Lock, Manifest,
Workflows, CRS-Ansichten und Archiv gemeinsam ändern müssen. Stattdessen haben
der Resolver und die Synchronisierungswerkzeuge des Frameworks die Änderung
erzeugt.

## Implementierungsentscheidung

| Komponente | Bisher | Neu |
| --- | --- | --- |
| ModSecurity | 3.0.18 | 3.0.19 |
| OWASP CRS | 4.30.0 | 4.31.0 |
| HAProxy und HAProxy HTX | 3.2.28 | 3.2.29 |
| Traefik | 3.7.22 | 3.8.3 |
| OpenSSL | 4.1.0 | 4.1.1 |
| AWS-LC | 5.13.0 | 5.19.0 |
| PCRE2 | 10.49 | 10.50 |
| go-ftw | 2.6.2 | 2.8.0 |
| Node.js | 26.13.0 | 26.15.1 |
| Ruff | 0.17.4 | 0.17.8 |
| Zizmor | 1.32.0 | 1.33.1 |
| OSV-Scanner | 2.7.1 | 2.8.1 |
| Scorecard | 5.6.0 | 5.7.0 |
| codeql-action | 4.39.3 | 4.39.7 |
| create-github-app-token | 3.3.0 | 3.5.0 |
| create-pull-request | 8.1.2 | 8.1.4 |
| dependency-review-action | 5.0.0 | 5.0.1 |
| setup-go | 7.0.0 | 7.1.0 |
| setup-node | 7.1.0 | 7.2.0 |

Die Pin-Synchronisierung nimmt jetzt ihr eigenes Checkout in `sys.path` auf, wie
es `sync-crs-contract-views.py` bereits tut.

Ruff 0.17.8 meldet in `refresh-connector-reports.py` eine lokale Variable, die
die importierte Funktion `connector_root` verdeckte. Das Profil `bounded-smoke`
wäre dort mit einem `UnboundLocalError` abgebrochen; der Import hat jetzt einen
eigenen Namen.

`.gitleaks.toml` nimmt einen weiteren öffentlichen Wert aus: den Commit von
`create-github-app-token` 3.5.0, nur als genau diesen Wert und nur in
`ci/lib/common.sh`. Er stimmt mit dem Upstream-Tag überein.

Diese Versionen bleiben bewusst unverändert:

- `sonarqube-scan-action` bleibt bei 8.4.1. Der Sonar-Vertrag des Frameworks und
  die Komponenten-Synchronisierung des Connector-Repositorys akzeptieren nur
  diesen Commit. Das Update braucht daher einen abgestimmten Übergang in beiden
  Repositorys.
- ShellCheck 0.12.0, `sonarqube-scan-action` 9 und PyYAML 6.0.5 sind Releases,
  die der Resolver einer manuellen Prüfung vorbehält.
- Der geschützte NGINX-Root-Broker behält CRS 4.30.0 und NGINX 1.31.4. Diese
  Literale bilden einen eigenen geprüften Vertrauensanker und folgen einem
  geschützten Gitlink.
- `test_compiler_guides.py` erwartet ModSecurity 3.0.18 in den Anleitungen des
  Connector-Repositorys und kann sich nur gemeinsam mit ihnen ändern.

## Geänderte Dateien und Tests

- Pins und Locks: `ci/lib/common.sh`, `ci/provisioning/runtime-component-lock.json`,
  `ci/provisioning/runtime-components.manifest.json`,
  `ci/tooling/security-tools.lock.yml`
- Workflows: die sieben Dateien unter `.github/workflows/`, die eine erneuerte
  Action oder die Node.js-Version verwenden
- CRS-Ansichten: der Framework-Vertragskatalog, `crs_sqli_anomaly_block.yaml` und
  die drei With-CRS/no-MRTS-Schemas
- Generiert: `active-cases.json` und `test-selection-archive.generated.json`
- `TEST-COVERAGE-SUMMARY.md`: `coverage_summary_stamp.py --mark-stale` hat nur den
  Stempel und die Aktualitätszeile geändert, weil sich die CRS-Falldatei geändert
  hat. Alle Zahlen sind unverändert.
- Dokumentation: `docs/github-actions-workflow-security.de.md` und die englische
  Fassung
- Tests: Ein neuer Test führt die Pin-Synchronisierung als Skript aus einem
  anderen Verzeichnis aus; ohne die Import-Korrektur schlägt er fehl.
  `test_component_sbom.py` erwartet die neuen HAProxy- und Traefik-Versionen.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Ergebnis |
| --- | --- | --- |
| `update-workflow-tools.py validate-canonical-generated-candidate --verify-tool-assets --validate-proposed-tree` | 0 | Kandidat akzeptiert, Tool-Assets passen zu ihren Digests |
| `make` für 13 Prüfungen: Komponenten-Lock, Komponenten, Common-/Python-/Workflow-/CRS-Pins, Python-Version, Workflows, Dokumentationslinks, zweisprachige Dokumente, Variablen, Pfade, Change Records | 0 | Alle bestanden |
| `unittest discover -s tests/makefile_contract`, `tests/contract_api`, `tests/ci_security` | 0 | Alle bestanden |
| `unittest discover -s tests/no_crs` | 1 | 710 Tests, 18 fehlgeschlagene Fälle; die Basisrevision meldet dieselben 18 |
| `unittest discover -s tests/security_regression` | 1 | 605 Tests, 45 fehlgeschlagene Fälle; die Basisrevision meldet dieselben 45 |

## Sicherheitsauswirkung

Die Aktualisierung übernimmt aktuelle Upstream-Releases, darunter die
Wartungsreleases ModSecurity 3.0.19, OpenSSL 4.1.1 und HAProxy 3.2.29. Dieser
Record bewertet deren einzelne Advisories nicht.

## Dokumentation und Runtime-Evidenz

Die Anleitung zur Workflow-Sicherheit nennt die neuen Action-Versionen in beiden
Sprachen. Mit den neuen Komponenten wurde keine Host-Runtime gebaut oder
gestartet.

## Nicht ausgeführte Prüfungen

Die vollständige Host-Kampagne hinter `ON_DEMAND_TESTS=1` lief nicht, weil sie
eine eigene Freigabe braucht. Der lokale Sonar-Secrets-Scan erreichte seinen Host
nicht; der Diff wurde von Hand auf Zugangsdaten geprüft, und die CI führt einen
eigenen Secret-Scan aus.

## Einschränkungen und Restrisiko

Die Coverage-Zusammenfassung bleibt als veraltet markiert, bis jemand
`make generate-test-matrix` ausführt.

Host-Builds mit den neuen Versionen von HAProxy, OpenSSL, AWS-LC, PCRE2 und
ModSecurity belegt erst die CI oder ein späterer Host-Lauf. Draft #307 wählt
ebenfalls ModSecurity 3.0.19 und wird in `ci/lib/common.sh` in Konflikt geraten.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde gegen den Versionsplan geprüft. Die Änderung wird als
Draft-Pull-Request für CI und SonarQube Cloud ausgeliefert.
