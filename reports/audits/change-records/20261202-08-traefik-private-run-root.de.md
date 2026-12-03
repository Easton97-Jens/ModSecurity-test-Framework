# Change Record

**Sprache:** [English](20261202-08-traefik-private-run-root.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | 20261202-08-traefik-private-run-root |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | 5b83900b |
| Issue oder Pull Request | Noch nicht veröffentlicht |

## Motivation und Problemstellung

Kanonische benannte Traefik-H1-Läufe erzeugten ihr Rohverzeichnis mit der umask
des Aufrufers. Bei umask022 entstand0755; der private Harness wies dies vor dem
ersten Hostfall ab. Die Frischeprüfung verbietet außerdem das Voranlegen.

## Betroffene Komponenten und Sicherheitsgrenzen

Kanonischer Framework-Runner, gezielte Verzeichniszulassungstests und
Spezialistenarchiv. Parent-Quelle und Gitlink unverändert. MRTS bleibt read-only.

## Akzeptanzkriterien

Beide benannten Traefik-H1-Profile erzeugen eine frische0700-Rohwurzel im Besitz
des aktuellen Benutzers. Vorhandene Verzeichnisse und Symlinkpfade werden ohne
chmod oder Wiederverwendung abgewiesen. Andere Profile behalten ihr Verhalten.

## Untersuchte Alternativen

Eine restriktive Aufrufer-umask kann die Abweichung verdecken. Voranlegen oder
chmod eines früheren Laufs würde die bestehende Frischegrenze verletzen.

## Implementierungsentscheidung

Für exakt die benannten Native-/MRC1-Full-Lifecycle-Profile erst den Elternpfad,
dann das Blatt exklusiv mit mkdir-Modus0700 erzeugen. Checkout-, Symlink- und
Frischeprüfungen sowie den separaten NGINX-Worker-Traversalvertrag erhalten.

## Geänderte Dateien und Tests

Kanonischer Runner und gezieltes Testmodul, das dessen tatsächlichen
Verzeichniszulassungs-Shellblock ausführt. Abgedeckt sind Modus unter umask022,
Besitzer, bestehende/fremdbesessene Wurzeln, Symlinkblätter/-vorfahren,
Checkout-Ablehnung und generische Moduskompatibilität.

## Befehle und Ergebnisse

| Befehl | Exitcode | Kurzes Ergebnis | Run-ID oder erlaubter Evidenzpfad |
| --- | --- | --- | --- |
| Gezielte Private-Root-/Canonical-Collection-Unittestmodule | 0 | 14 Tests im Hostkontext bestanden | Externer Tasklauf t07-resume-20261202 |
| sh -n kanonischer Runner | 0 | Shellsyntax bestanden | Derselbe Tasklauf |

## Sicherheitsauswirkung

Der neue Zweig erzeugt sein Blatt exklusiv und ändert keinen bestehenden
Besitzer oder Modus. Der Harness verlangt weiterhin exakt0700, aktuellen Besitz
und sichere Vorfahren. Die generische Auswahl erhält keinen neuen Bypass.

## Dokumentation und Runtime-Evidenz

Dieser Record beschreibt nur die Verzeichnisvoraussetzung. Unit-Fixtures
attestieren keinen Traefik-Hostfall und promoten keine Connector-Capabilities.

## Nicht ausgeführte Prüfungen

Keine Hostabnahme und keine gehosteten CI-/SonarCloud-Gates durch diesen Worker.
Lokale Sonar-CLI/Hooks bleiben auf ausdrückliche Nutzeranweisung ausgesetzt.

## Einschränkungen und Restrisiko

Kanonische Hostabnahme auf den final integrierten Revisionen bleibt nötig.
Die Fremdbesitzer-Fixture benötigt root; unprivilegierte Läufe überspringen sie.

## Finaler Diff- und Review-Status

Abgegrenzte Quelle, Tests und Record-Paar geprüft. Dokumentations-, Archiv- und
Whitespaceprüfungen stehen im externen Plan. Kein Push oder Merge.
