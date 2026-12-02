# HAProxy HTX: Exakte Wiederverwendung des sicheren Phase-4-Belegs

**Sprache:** Deutsch | [English](20261202-04-haproxy-p4-safe-exact-reuse.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-04-haproxy-p4-safe-exact-reuse |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `36af61b0ae1b3e151f077ec9de08a7bbdb736c84` |
| Issue oder Pull Request | Lokale Folgearbeit; kein PR erstellt |

## Motivation und Problemstellung

Der native HTX-H1-Runner lieferte bereits einen echten PASS für `phase4_deny_after_commit_log_only_safe`, während der engere ausgewählte Katalogfall `phase4_deny_after_commit_log_only` auf `NOT_EXECUTED` blieb. Dieselbe echte Entscheidung erfüllt beide Verträge, wenn Transaktion, Regel, Phase, Safe-Aktion, EOS und sichtbare Antwort gebunden sind. Ein Fallname oder HTTP 200 allein reicht dafür nicht.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigener No-CRS-Quell-Collector, ein gezieltes Regressionsmodul, aktive Quellenbindung/Archiv und diese zweisprachige Dokumentation. Parent-Produkt, nativer Host und MRTS bleiben unverändert. Die Abbildung behauptet weder den nicht unterstützten Modus `minimal` noch H2-Streamwirkung.

## Akzeptanzkriterien

Der generische Fall entsteht nur, wenn der ursprüngliche Safe-Fall mit genau einer vollständigen nativen HTX-Phase-4-Entscheidung für seine Transaktion besteht. Native Run-/Modusbindung, Regel 1100301, angefordertes Deny/tatsächliches Log-only, committed Header, Body/EOS, Original 200/sichtbar 200, kein Abort und ein verifiziertes Clientresultat sind nötig. Der kanonische Normalizer prüft den generischen Fall erneut. Fremde, unvollständige, doppelte, Strict- oder fehlgeschlagene Beobachtungen dürfen keinen Alias erzeugen.

## Untersuchte Alternativen

Ein PASS allein aus dem Summary-Status würde native Ereignis- und Transaktionsprüfungen überspringen. Eine identische zweite Hostanfrage hätte keinen zusätzlichen fachlichen Beleg. Exakte Wiederverwendung erhält eine beobachtete Ausführung und beide Katalogidentitäten.

## Implementierungsentscheidung

Der Collector akzeptiert nur den nativen HTX-Safe-Fall als Quelle und den generischen Log-only-Fall als Ziel. Für explizite Fallzeilen und den tatsächlichen nativen Summary-Pfad verlangt er das vollständige geschlossene Phase-4-Ereignis und genau eine passende Originalentscheidung vor Ereignis-Deduplikation und keine abweichende kanonische Safe-Entscheidung. Der Summary-Pfad bindet zusätzlich die kanonische Run-ID; der Zeilenpfad prüft Clientstatus, Ereignismetadaten, Regel und Transaktionsidentität. Der unveränderte Finalizer prüft die Quellbeobachtung gegen aufbewahrte Ereignisse und den generischen Katalogvertrag. Ein Review zeigte, dass der erste Commit den nativen Summary-Pfad nicht erreichte; dieser Folgefix schließt die Funktionslücke.

## Geänderte Dateien und Tests

`collect-no-crs-source.py`, `test_haproxy_p4_safe_exact_reuse.py`, aktiver Inventar-Digest, generiertes Testarchiv sowie EN/DE-Records. Die sechs neuen Tests prüfen Zeilen- und nativen Summary-Pfad bis zum Normalizer, fehlgeschlagene/fremde/fehlende EOS/falsche Modi/doppelte Originalentscheidungen, abgeleitete Fremdtransaktionen und fehlgeschlagenen Quellstatus. Der Summary-Pfad wurde außerdem lesend an einem echten aktuellen HTX-Ereignis geprüft; daraus folgt kein neuer Host-PASS dieser Revision. Bestehende Collector- und Exact-Reuse-Tests bleiben anwendbar.

## Befehle und Ergebnisse

Neues fokussiertes Testmodul: 6/6 PASS. Finaler kombinierter Collector-/Exact-Reuse-Satz: 60 Tests, 57 PASS und 3 bestehende Gitlink-Kontext-Skips, Exit 0. Native Inventarbindung und generiertes Archiv gehören zur Abschlussprüfung; exakte terminale Befehle/Ergebnisse stehen im lebenden Ausführungsplan.

## Sicherheitsauswirkung

Keine Status-only-Promotion, Gate-Änderung, Produktregeländerung oder Abschwächung bestehender Receipt-Prüfungen. Der Alias verlangt dieselbe native Intervention und Clientbeobachtung. Es werden keine Body- oder Zugangsdaten übertragen.

## Dokumentation und Runtime-Evidenz

Der englische Begleiter beschreibt denselben Umfang. Das bisherige aktuelle HTX-Phase-4-Rohereignis diente als Vertragsgrundlage, ist aber kein Hostresultat für diese neue Framework-Revision. Ein frischer kanonischer Hostlauf auf der integrierten Revision ist vor einem gezählten Live-PASS erforderlich.

## Nicht ausgeführte Prüfungen

Vollständiges `test-active`, CRS und H2 haben eigene 05-Abnahmen. Lokaler Sonar-Scan/Hook entfällt gemäß ausdrücklicher Nutzeranweisung. Für diesen lokalen Slice gibt es keinen GitHub-Push, CI-/Cloud-Gate, PR oder master-Merge.

## Einschränkungen und Restrisiko

Ein generischer H1-Safe-Log-only-Anspruch ist im Umfang. Strict/Off/Reject, positiver P4-Precommit-Deny, H2 und die weiteren ausgewählten Lifecycle-Fälle bleiben eigenständig. Vor Lieferung sind frische Hostvalidierung und kombinierter Branch-Review erforderlich.

## Finaler Diff- und Review-Status

Die Änderung liegt nur im Framework in einem isolierten Worktree. Parent-Pin und MRTS bleiben unberührt. Finaler Quelldiff und generierte Artefakte sind vor der Kombination mit weiteren HAProxy-Slices zu prüfen.
