# Change Record

**Sprache:** [English](20261202-02-sdk-contract-spdx-lines.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-02-sdk-contract-spdx-lines |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654` |
| Issue oder Pull Request | Framework-Pull-Request für den Branch `claude/b3-spdx-sdk-contract-20261202` |

## Motivation und Problemstellung

Review-Punkt B3 ergänzt `SPDX-License-Identifier: Apache-2.0` in jeder
Parent-Quelldatei. `check-common-sdk-contract.py` wertet jeden Servernamen in
einer Common-Datei, auch in Kommentaren, als Integrationsbezug, solange die
Datei nicht ausdrücklich sagt, dass keine Integration gemeint ist. Der
Lizenzbezeichner „Apache-2.0“ ließ deshalb jede Common-Datei mit
`server-specific token 'apache' lacks non-integration context` scheitern.

## Betroffene Komponenten und Sicherheitsgrenzen

`connector_suite/modsecurity_connector_ci/checks/common/check-common-sdk-contract.py`.
Die Host-Neutralitätsregel für Common gilt für jeden anderen Text weiter.
Parent-Gitlink unverändert; MRTS nur lesend.

## Akzeptanzkriterien

- Eine Zeile, die nur aus einem SPDX-Lizenzbezeichner besteht, wird vor der
  Suche nach Servernamen entfernt. Der Bezeichner ist ein Wort aus Buchstaben,
  Ziffern, Punkt, Plus oder Minus, optional in einem C-, Zeilen- oder
  Rautenkommentar.
- Ein Servername an jeder anderen Stelle, auch auf einer SPDX-Zeile mit
  weiteren Wörtern, schlägt weiterhin fehl.
- Die Prüfung verbotener Includes liest weiterhin den unveränderten Text.

## Untersuchte Alternativen

Die Parent-Köpfe um eine Formulierung wie „no connector“ zu ergänzen, wurde
verworfen: Das würde die Heuristik über den Wortlaut statt über die Bedeutung
erfüllen, und eine Standard-SPDX-Zeile darf keinen weiteren Text tragen.

## Implementierungsentscheidung

`SPDX_LICENSE_LINE` erkennt nur vollständige SPDX-Zeilen, und die
Token-Suche nutzt den Text ohne sie.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/checks/common/check-common-sdk-contract.py`
- `reports/audits/change-records/20261202-02-sdk-contract-spdx-lines.md` und `.de.md`

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder freigegebener Evidenzpfad |
| --- | --- | --- | --- |
| Prüfung gegen den Parent-B3-Branch (313 Dateien mit SPDX-Kopf, PR #486) | 0 | `common-sdk-contract: pass`; die unveränderte Prüfung scheitert an der ersten Common-Datei | `b3-spdx-20261202` |
| Prüfung gegen Parent-`master` `d056959c` | 0 | bestanden, ohne Köpfe kein geändertes Verhalten | `b3-spdx-20261202` |
| Mutation: `/* apache hook */` in einem Common-Header | 1 | mit der bestehenden Meldung abgelehnt | `b3-spdx-20261202` |
| Mutation: `/* SPDX-License-Identifier: Apache-2.0 nginx hook */` | 1 | abgelehnt (`nginx` ohne Kontext) | `b3-spdx-20261202` |
| `ruff check` auf dem Skript; Inventar-Bindings und Testansichten `--check` | 0 | sauber, verifiziert | `b3-spdx-sdk-20261202` |
| `make check-documentation test-change-record-contract` | siehe letzter Abschnitt | siehe letzter Abschnitt | `b3-spdx-sdk-20261202` |

## Sicherheitsauswirkung

Keine Abschwächung der Host-Neutralitätsregel für Common: Nur ein
alleinstehender Lizenzbezeichner wird ignoriert, und Mutationen mit echten
Serverbezügen scheitern weiterhin.

## Dokumentation und Runtime-Evidenz

Keine Änderung an Dokumentation für Leser. Keine Runtime-Evidenz.

## Nicht ausgeführte Prüfungen

Der vollständige Parent-`quick-check` mit dieser Framework-Revision ist im
Parent-B3-Pull-Request festgehalten.

## Einschränkungen und Restrisiko

Ein Lizenzbezeichner aus einem Wort, der zufällig einem Servernamen gleicht,
würde auf einer SPDX-Zeile ignoriert; eine solche SPDX-Lizenz gibt es nicht.

## Finaler Diff- und Review-Status

Gestagter Diff und Whitespace vor dem Commit geprüft; nur Framework-Dateien.
Parent-Gitlink-Disposition: `update_required` nach dem Merge.
