# Änderungsbericht zur Apache-H1-Collector- und Proof-Bindung

**Sprache:** Deutsch | [English](20261202-04-apache-h1-collector-proof-followup.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | `20261202-04-apache-h1-collector-proof-followup` |
| UTC-Datum | 2026-12-02 |
| Framework-Lieferbasis | `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654` |
| Erhaltener Folgestand | `2fb505234ef1ef9c0d45de9ea0cce9f361e7fbb0` |
| Issue oder Pull Request | [Framework-PR #223](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/223), Fortsetzung des gemergten [Framework-PR #209](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/209) |

## Motivation und Problemstellung

Die Apache-H1-Smoke-Zusammenfassung erwartete YAML-Dateinamen, obwohl zwei Phase-4-Fixtures andere Laufzeit-Fallkennungen veröffentlichen. Das zusätzliche FirstByte-Kind erbte den Ausgabekanal des Starters und konnte seine Diagnose verlieren, wenn dieser Kanal geschlossen wurde. Sein Fehler konnte außerdem einen früheren Stage-Fehler ersetzen.

Das generische Protokollgate verlangte für den Off-Sentinel einen Interventionsevent, obwohl dessen dedizierter Originalproof gerade das Fehlen dieses Events bezeugt. Eventgebundene Off-Deny-Evidenz benötigte außerdem ein Quellfeld, das das generische Client-Identitätsgate ablehnte. Die Gegenprüfung reproduzierte anschließend falsche Annahmen über alternative Fall-ID-Felder, eine abweichende kanonische Quelle sowie kanonische Entscheidungs- oder Katalogmetadaten, die einem ansonsten gültigen Originalproof widersprachen.

Eine spätere ergänzende MIME-Diagnose auf Framework `95a36485b592677fef795cce7bcc8b23e0b72611` endete vor dem HTTPD-Start mit Exit 77: Der Apache-Harness übergab `--body-marker`, die CLI des synchronisierten MIME-Helfers akzeptierte diese Option jedoch nicht. Damit wurde ein widersprüchlicher Framework-Aufruf sichtbar; eine MIME-Entscheidung des Connectors wurde dabei nicht gemessen.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Framework-Änderung umfasst `connector_suite/adapters/apache/harness/run_apache_smoke.sh`, `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-no-crs-baseline.sh`, `connector_suite/modsecurity_connector_ci/runtime/lifecycle/apache_phase4_content_type_synchronized_upstream.py`, `ci/checks/catalog/no_crs_baseline.py`, ihre fokussierten Tests und generierte Inventar-/Archivbindungen. Die Grenze ist die Identität und Veröffentlichung von Evidenz: Fall, Lauf, Quelle, Request, Protokoll, Entscheidung, Originalartefakt-Authority und Digests müssen übereinstimmen, bevor ein PASS erhalten bleibt. Die Änderung bearbeitet weder Connector-Produktquellen noch Parent-Gitlink oder MRTS.

## Akzeptanzkriterien

- Die ausgewählten Laufzeit-IDs erreichen den strengen Summary-Vollständigkeitsguard; fehlende, doppelte und unerwartete Ergebnisse schlagen weiterhin fehl.
- FirstByte-Ausgaben bleiben über den vorhandenen Sanitizer erhalten; ein früherer Stage-Fehler bleibt bei einem späteren Kindfehler bestehen.
- Gültige Off-Sentinel- und Deny-Proofs bestehen ihre dedizierten HTTP/1-Prüfungen; falsche Quelle/Lauf, Identitätsaliase, Katalogwerte, Entscheidungsfelder und Transaktionen schlagen bei der finalen Validierung konsistent fehl.
- Jeder tatsächliche Framework-Fallschreiber erhält genau eine explizite validierte Ausgabe-Authority; verschobene Kopien sowie fehlende, falsche oder doppelte Argumente schlagen im Regressionstest fehl.
- Der MIME-Helfer akzeptiert die beiden registrierten Bodymarker, erhält den Standard bei ausgelassener Option, gibt die ausgewählten Bytes nach der Synchronisationsbarriere weiter und weist einen unbekannten Marker vor Veröffentlichung eines Listeners ab.

## Untersuchte Alternativen

Das Entfernen des Summary-Vollständigkeitsguards, ein erfundener Off-Sentinel-Event, eine ausgelassene Quellbindung oder gelockerte Payload-Redaktion würden den Evidenzvertrag schwächen. Eine globale Literalanzahl von vier auf drei zu ändern würde einen fragilen Test erhalten. Der gewählte Ansatz verwendet Laufzeitmetadaten, den vorhandenen Originalproof-Prüfer und erfasste Argumente der drei tatsächlichen Schreiber.

## Implementierungsentscheidung

Ausgewählte IDs werden mit `runtime_case_id(load_case(...))` aufgelöst. FirstByte-stdout/stderr werden in lauflokalen Dateien erfasst und für die Sanitization an die vorhandenen rohen Stage-Logs angehängt; der erste Stage-Status ungleich null bleibt erhalten. Nur die dedizierten Apache-Off-Verträge verwenden ihren Originalproof-Prüfer. Akzeptierte Eingaben über `case_id`, `case` und `name` werden vor der Quellprüfung aufgelöst; die finale Konsistenzvalidierung wiederholt die Lauf-/Quellbindung. Aktion, Modus, Commit und Transaktionsmetadaten von Off-Deny werden an den erneut geöffneten, hashgeprüften nativen Event gebunden, Phase/Regel an den Katalog. Das eventgebundene Quellfeld ist nur zulässig, wenn dieser dedizierte Proof validiert.

Der aktuelle Framework-Master wird als Abhängigkeit integriert. Generierte Quellbindungen werden über die nativen Inventar- und Archivwerkzeuge aktualisiert. Der stabile, vom Inventar ausgewählte Name des Vollständigkeitstests bleibt mit seinen erweiterten Assertions für fehlende/doppelte/unerwartete Ergebnisse erhalten.

Die MIME-CLI lässt über `--body-marker` ausschließlich `no-crs-response-body-marker` und `no-crs-phase4-exec-sentinel` zu; ohne Option bleibt `no-crs-response-body-marker` erhalten. Die ausgewählten UTF-8-Bytes werden zum späteren Chunk des synchronisierten Upstreams. Die bestehenden MIME-, Timeout-, Control-Root-, Pause/Release-, EOS- und Evidenzregeln bleiben wirksam.

## Geänderte Dateien und Tests

Die fokussierte Abdeckung umfasst `test_apache_smoke_case_output_root.py`, `test_native_first_byte_shell_environment.py`, `test_result_identity_contract.py` und `test_apache_off_proof.py`. Der Writer-Test führt `case-info`, `request-window` und `materialize` mit Argumenterfassung aus. Neun Mutationen entfernen, ändern oder duplizieren jeweils die Authority; eine Kopie an anderer Stelle erfüllt den Vertrag des Schreibers nicht. Off-Regressionen prüfen akzeptierte Identitätsaliase, abweichende kanonische Quelle/Lauf, geänderte Entscheidungen/Transaktionen, abweichende Katalogphase/-regel sowie legitime eventlose Sentinel- und eventgebundene Deny-Kontrollen.

`test_apache_phase4_content_type_synchronized_upstream.py` startet die tatsächliche Helfer-CLI und liest deren originale chunked HTTP/1-Wire-Ausgabe für ausgelassenen Marker, Standardmarker und Sentinel. Der Test prüft den Custom-MIME-Header, den 17-Byte-Präfix in der Pause vor EOS, das Fehlen des Markers vor Freigabe, die exakten abschließenden Chunkbytes, vollständige Serverevidenz ohne gespeicherten Payload und den geschlossenen Listener. Unbekannte Eingaben enden mit Exit 2, ohne Kontrolldateien zu veröffentlichen.

Die Apache-Beispielprüfung folgt jetzt der aktuellen EN/DE-Konfigurationstabelle und den Links zur generierten Referenz. Sie prüft progressive Bucket-Weitergabe und Safe-Log-only-Verhalten in den kompakten Beispielen; die strengeren Aussagen zur Weitergabe ohne Warten auf EOS und zur Aufbewahrung ausschließlich des terminalen EOS-Fragments bleiben in den generierten Referenzen geprüft. Whitespace-Normalisierung entkoppelt die Semantik von Markdown-Zeilenumbrüchen.

## Befehle und Ergebnisse

Der auf Abruf gewählte `test_apache_phase4_config_defaults.py` kompiliert `apache_phase4_config_probe.c` gegen den tatsächlichen Apache-Resolver-Header und die Common-Konfigurations-/Statusquellen des ausgewählten externen Parent. Fünf native Primitiveprüfungen decken den ungemergten Unset-Modus mit wirksamem Off, alle expliziten Modi, Safe-/Strict-Vererbung des Parent durch ein Unset-Child, die explizite Child-Off-Überschreibung und den gemergten Off-Standard ab. Bytesnapshots prüfen, dass Auflösung und Merge die Eingangskonfigurationen erhalten. Eine temporäre Header-Mutation mit falschem Standard kompiliert, lässt aber die ungemergte Standardprüfung scheitern. Diese Prüfungen belegen Konfigurationssemantik; frische Parent-Hostevidenz bleibt erforderlich.

| Verfahren | Exit | Beobachtetes Ergebnis | Laufbezogener Verweis |
| --- | --- | --- | --- |
| Fokussiertes Writer-Root-Modul | 0 | 8 Tests bestanden, einschließlich Argumenterfassung und neun Negativmutationen | `writer-oracle-plan.md` |
| Fokussiertes Off-Modul und benachbarte Collector-Module | 0 | 29 Off-Tests bestanden; 65 Collector-Tests OK mit 3 bestehenden Skips | `off-source-guard-plan.md` |
| Neue Off-Regressionen gegen den erhaltenen alten Collector | 1 | 14 Assertion-Fehler ohne Errors belegen die ursprünglichen Lücken | `off-source-baseline-red.json` |
| Erneute Prüfung historischer v8-Originalproofs | 0 | Legitimer Sentinel und alle drei Deny-Identitätsformen akzeptiert; falsche Quelle sowie Entscheidungs-/Katalogmutationen abgewiesen | `off-source-native-v8-recheck.json` |
| Native Inventar-/Archiv-/Katalog- und Integrationsprüfungen | 0 | 8 Prüfungen bestanden; 110 fokussierte Tests OK mit 3 bestehenden Skips; aktives Inventar 100/100, Katalog 168 | `resume-master-integration-checks/receipt.json` |
| CLI-Modul des synchronisierten MIME-Helfers | 0 | 8 Tests bestanden; tatsächliche Loopback-CLI/Wire, beide registrierten Marker/Standard, Pause/Release/EOS, Cleanup und ungültige Eingaben geprüft; beide geänderten Dateien syntaktisch geparst | `mime-cli-fix-plan.md` |

Die Verweise sind relativ zum erhaltenen Task-Lauf `chat04-apache-20261129.pgnh2j`. Dessen Übergangsbericht `apache-fallledger.md` dokumentiert spätere Quellenfreezes und Hostevidenz. Diese Einträge beschreiben die beobachteten lokalen Quell-/Proof-Prüfungen; spätere Evidenz behält ihre eigene Revisions- und Laufidentität.

Beim kanonischen Statuslesen ist die Apache-Off-Lauf-/Quellbindung für behauptetes PASS, Live-Ausführung oder einen erhaltenen Off-Beleg erforderlich. Nicht ausgeführte Katalogplatzhalter ohne Beleg behaupten diese Evidenz nicht und benötigen daher keine Lauf-/Quellfelder. Regressionen verwerfen weiterhin fehlende oder fremde Bindungen für alle drei Evidenzbehauptungen, erhalten inaktive Zeilen und prüfen Finalisierung sowie erneutes Lesen einer abgeschlossenen Clientbeobachtung.

## Sicherheitsauswirkung

Die korrigierten Pfade verhindern, dass widersprüchliche Evidenz zu kanonischem PASS hochgestuft wird. Originalproof-Wiederholungen prüfen den Quellalias-Bypass und die alternativen Metadatenmutationen mit legitimen Kontrollen. Artefakt-Authority, Digestprüfung, Requestfenster, Payload-Redaktion und der negative Eventzeuge des Sentinels bleiben wirksam. Die Befunde betreffen die Framework-Evidenzintegrität; sie belegen keine ausnutzbare HTTP-Produktschwachstelle.

## Dokumentation und Runtime-Evidenz

Dieses Berichtspaar dokumentiert die Framework-Änderungen. Jedes native Ergebnis behält seine exakten Parent-/Framework-Revisionen und Originalbundles. Die nachstehende abgeschlossene r15-Qualifikation gilt ausschließlich für Parent P5 `9fb3b786949cb0be92cdec9b49c2dfba3ae34d01` / Framework F4 `0033f1c8936bd9b5c5dc6484e84acde5d61f5fcf`; spätere Product-/Framework-Bindungen benötigen eine eigene Qualifikation. Die folgenden früheren Vorbereitungs- und Korrekturabsätze sind historische Momentaufnahmen einschließlich der damals offenen Gates und kein aktueller Lieferstatus.

**Abgeschlossene r15-Qualifikation, 2026-12-03:** H1 bestand 21/21 ausgewählte Identitäten, Launcher Exit 0 und getrennten Original-Evidencechecker Exit 0. H2 bestand 15/15 mit allen vier Originalstufen Exit 0, 15 verifizierten Fallcleanups, keiner erzwungenen Bereinigung und keinem offenen Listener. Strict erhielt ein 18/45-Byte-Zielpräfix vor `RST_STREAM` Code 2; Peer und Folgeanfrage erreichten jeweils HTTP 200/26 Bytes auf derselben h2-Verbindung. Dies belegt keine allgemeine Verhinderung einer Offenlegung. Alle vier Zusatzgruppen bestanden ihre vier Stufen. Die fünf begrenzten ACLs wurden bytegleich zur Baseline SHA256 `e6c5d7d28cbdca2ba0a8131e9745f7ffef0827556c030a70bb3a1377e9c4a167` restauriert; die abschließende Bereinigung beobachtete 81 Ports, 0 belegt und 0 lebende Taskprozesse. Der korrigierte unabhängige Audit `r15-final-independent-audit-after-strict-fix.json` bestand. Sein erster NOT_VERIFIED-Beleg bleibt erhalten: Eine zusätzliche Auditorbedingung war zu streng, ihre Korrektur wurde unabhängig geprüft; ursprüngliche Runtime-Validatoren und Evidenz blieben erhalten.

Exakt für P5/F4 schloss Parent-CI 59 Checks (54 Erfolg/5 Skip), 25/25 Workflows und 6/6 Pflichtchecks ab; Framework schloss 21 Checks (18 Erfolg/3 Skip), 14/14 Workflows ab. Beide primären Cloudanalysen meldeten 0 neue Issues und Quality Gate OK. `r15-current-head-ci-cloud.json` erhält die exakten Analyserevisionen und Ergebnisse. Diese Belege liegen unter dem erhaltenen Lauf `chat04-apache-20261129.pgnh2j`; sie qualifizieren keinen späteren Head. Cleanup ist eine Zeitpunktbeobachtung.

Die MIME-CLI-Korrektur ist als `88f0c7de5314765b5e5fdafec18ec7b9308e9401` integriert. Ihre Loopback-Tests allein für den Helfer belegen den CLI-/Fixture-Vertrag. Die frühere fehlgeschlagene MIME-Diagnose bleibt erhalten; native H1/H2- und ergänzende MIME-Evidenz müssen frisch an den anschließenden sauberen Framework-Quellenfreeze und die ausgewählte Parent-Revision gebunden werden.

**Folgekorrektur am nativen Analyserezept:**

Die vollständige gehostete Aufzeichnung aller 86 Quellen bestand anschließend auf Framework `e7cd8206a7f8d8ab4c2baba51a7208c1e0d39752`; die unveränderlich gepinnte private Diagnose-Action verlangte jedoch noch die alte Product-Fixture `ad4b6b62073a647a1d9497525224836b8f06affa` und wies die ausgewählte Revision `eef14ff1a99fb3d18e05f991d581115581861731` vor dem Scannerstart ab. Diese exakte Fixture-Grenze aktualisieren und die abgelöste Revision im Offline-Test ausdrücklich ablehnen. Den geprüften Action-Quellcommit `8492e9dd4d3a1ccedf33bd74da892b2867674c24` über die kanonische Quelle, den eingefrorenen Implementierungsdigest und den nativen Workflow-/Lockgenerator pinnen. Der Generator erlaubt die Migration ausschließlich von der tatsächlichen Vorgängerrolle `ed2de63098effb27933506a043cc7c55b7620568`; fremde und ältere Rollen werden weiter abgewiesen. Offline-Diagnostik-, Aufrufer- und Migrationsprüfungen prüfen diese Vorbereitung. Ein frischer gehosteter Scan und die Cloud-Abnahme des aktuellen Heads mit 0 neuen Issues/erfolgreichem Quality Gate bleiben erforderlich; kein lokaler Sonar-Scan wurde ausgeführt.

Die neuere Product-Eingabe zeigte außerdem veraltete Fixture-Zugriffe auf `authorization_service.runtime_lock`. Die HTTP-Requeststream-Fixture initialisiert und zerstört die tatsächliche `callback_lock` des aktuellen gemeinsamen Callbackpfads. Die beiden direkten Traefik-Session-Fixtures entfernen veraltete Mutex-Lebenszyklusaufrufe, weil das Product nun jede Session einem Worker zuordnet und gemeinsame Runtime-Ereignisse innerhalb von Common synchronisiert; diese Fixtures rufen keinen Worker-Zulassungslebenszyklus auf. Ihre Entscheidungs- und Fehlerassertionen bleiben erhalten. Alle 86 aktuellen nativen Einheiten kompilierten über die bestehenden Aufzeichnungsrezepte mit C17/C++17 und unverändertem Warnungsvertrag gegen Product `eef14ff1a99fb3d18e05f991d581115581861731`; verwendet wurden erhaltene unabhängige SDK-/NGINX-Entwicklungsheader außerhalb des aktiven Apache-Buildcaches. Dies belegt die Objektkompilierung. Zusätzliche Laufzeitprüfungen zeigten eine bestehende abweichende Dispatcher-Konfigurationserwartung und einen fehlenden Include-Pfad zum Companion-Test-Supportheader; keine davon wird als bestandene Laufzeitprüfung ausgegeben.

Die PR-Analyse stoppte vor dem Scan, weil das geschlossene native Rezeptinventar die neue Datei `apache_phase4_config_probe.c` ausließ. Diese gepflegte Quelle in die vorhandene C17-Compile-Aufzeichnung aufnehmen und im Offline-Analysevertrag das genaue Inventar mit 86 Quellen verlangen. Die Probe nutzt die tatsächliche `msc_config.h` des ausgewählten Products; deshalb pinnen Analyseworkflow und geschlossenes Workflow-Orakel die begleitende Product-Revision `eef14ff1a99fb3d18e05f991d581115581861731` mit diesem Resolver. Exakter Product-Checkout und Compileraufzeichnungsprüfungen bleiben wirksam. Quellausschlüsse, künstliche Resolver, Warnungsunterdrückungen oder Quality-Gate-Änderungen werden nicht ergänzt.

Die 21 Offline-Sonar-Analysevertragstests bestanden nach der Inventarkorrektur. Die neue Probe erzeugte außerdem mit den vorhandenen Analysecompilerargumenten, C17 und `-Wall -Wextra -Werror` gegen die ausgewählten Product-Header eine nicht leere Objektdatei. Dies sind lokale Vorbereitungsprüfungen; vollständige gehostete Compile-Aufzeichnung und Cloud-Analyse bleiben für den späteren PR-Head erforderlich. In dieser Vorbereitungsphase waren lokale Sonar-Scans auf Nutzeranweisung ausgesetzt; die Secrets-Scans wurden später wieder aufgenommen.

**Korrekturen der Cloud-Befunde:**

Die gehostete Analyse auf Framework `5aaf7931bff9ca46aca29692dc8881f5dc0ebfc5` wurde nach erfolgreicher Kompilierung aller 86 nativen Quellen abgeschlossen und meldete sechs neue Issues: einen Bug und fünf Code Smells, mit Quality Gate ERROR. Vier Befunde betrafen die Apache-Konfigurationsprobe (`c:S954`, `c:S5000` und zweimal `c:S1659`); der Collector überschritt die Grenze der kognitiven Komplexität (`python:S3776`), und der Shell-Fallselektor verwendete einen Positionsparameter direkt (`shell:S7679`). Dies sind beobachtete Ergebnisse dieser Revision; die folgenden Korrekturen benötigen eine weitere gehostete Analyse.

Die Konfigurationsprobe bindet nun den echten APR-Poolheader vor dem Apache-Konfigurationsheader ein, bezieht die APR-Flags über `apr-1-config`, vergleicht alle 14 benannten Konfigurationsfelder anstelle von Strukturpadding und deklariert jeden Konfigurationssnapshot einzeln. Die fünf fokussierten Regressionstests erhalten alle neun Default-/Vererbungsszenarien; Mutationsprüfungen weisen Änderungen an jedem der 14 Felder zurück. Alle 86 nativen Quellen kompilierten erneut mit dem bestehenden strengen Aufzeichnungsrezept. Der Collector zieht ausschließlich seine vorhandene Prüfung reservierter Clientfelder in einen Helfer und erhält die Apache-Off-Ausnahme für Quellrevision/Protokoll sowie denselben Fehlertext; 29 Apache-Off-Tests, 59 Identitäts-/Migrationstests und 512 Vergleiche des alten und neuen Verhaltens bestanden. Der Shell-Selektor weist seinen Fallpfad einer benannten POSIX-Shellvariablen zu, bevor er ihn an Python übergibt; acht Harness-Tests und beide Shellsyntaxprüfungen bestanden. Diese Prüfungen ersetzen keine native H1/H2-Abnahme.

Die separate Formatkorrektur des kanonischen Pin-Tests bestand aus zwei von CI geforderten Zeilenumbrüchen und dem generatorverwalteten Archivdigest. Ihr Python-AST war unverändert; 14 fokussierte Tests, der Wartungsgenerator und die Zulassung der 100 aktiven Fälle bestanden. Ruff war in dieser Vorbereitungsphase lokal nicht verfügbar; spätere P5-/F4-CI bestand wie oben angegeben. Inventar- und Archivänderungen entstehen durch die gepflegten nativen Generatoren. Lokale Sonar-Scans waren in dieser Vorbereitungsphase ausgesetzt; Cloud-Ergebnisse behalten ihre exakt aufgezeichnete Revision. Der Nutzer gab die verpflichtenden Secrets-Scans später wieder frei.

## Nicht ausgeführte Prüfungen

Die frühere Berichtserstellung und das Cloud-Ergebnis mit sechs Befunden auf Framework `5aaf7931bff9ca46aca29692dc8881f5dc0ebfc5` sind historisch. Das spätere Paar P5/F4 schloss die oben genannte native H1/H2-, Zusatzkontroll-, CI- und Cloud-Qualifikation ab. Dieser Bericht behauptet keinen Framework-Sanitizer-Build. Lokale Sonar-Secrets-Scans wurden durch spätere Nutzeranweisung wieder freigegeben. Jeder spätere PR-Head benötigt seine anwendbare CI-, SonarQube-Cloud- und native Evidenz unabhängig; dieser Bericht sagt deren Ergebnisse nicht voraus.

## Einschränkungen und Restrisiko

**Jüngster Quellenabgleich:** Product-Kandidat `b75bce10cd96229a02223517d8d92e6f48f7680e` integriert Master `f823be9541d053afcb82980caba2ecdd8ab89de7` (Framework-Pin, Versionslock und Workflow-Metadaten) und korrigiert sein Change-Record-Paar für wiederaufgenommene Secrets-Scans. Framework-Master `1b8a0905ea503240e471d5acece7e90890d4cfdf` ist mit seinen gemeinsamen Status-/Collector-Ergänzungen integriert; die zwei generierten Inventar-/Archivkonflikte wurden regeneriert. Der ausgewählte Apache-H1-Vertrag enthält weiterhin 21 Pflichtfälle; fehlende ausgewählte Fälle bleiben Fehler, ohne `NOT_EXECUTED` zu unterdrücken. Private Action-Fixture, Workflow und Orakel binden nun den exakten Product-Kandidaten und lehnen die abgelöste Revision `050b50b7a5bf163738ce8ba652b3a4d0a6f0c08a` ab. Neue CI-, Cloud- und Hostabnahmen für die aktuellen Heads bleiben erforderlich.

`full-lifecycle-apache`, kanonische Evidenzvalidierung und TLS-ALPN-H2-Originalbundle-Validierung sind getrennte Evidenzschichten, die für das exakte r15-Paar oben bestanden wurden. Ein historisches PASS oder lokaler Test qualifiziert keine andere Revision. Strict-Reset-Evidenz erhält tatsächlich empfangene Bytes und Peer-/Folgeanfrage-Beobachtungen derselben Verbindung; daraus folgt keine allgemeine Behauptung zu verhinderter Offenlegung oder Precommit-Deny. Kontrollierte Enginefehlerproben verwenden getrennt instrumentierte Module. Erhaltene sanitizierte Projektionen und Clientartefakte bewahren ihre dokumentierte Evidenzgrenze.

## Finaler Diff- und Review-Status

Dieser EN/DE-Bericht begleitet Framework-PR #223 durch Quell-, generierte Metadaten- und Product-Bindungsänderungen. Die abgeschlossenen r15-Ergebnisse bleiben auf P5/F4 begrenzt; spätere exakte Heads werden getrennt geprüft. Lokale Quellprüfungen und unabhängiger Action-Implementierungsreview gehen jedem unveränderlichen Pin voraus. Weder Merge noch Parent-Gitlinkupdate sind impliziert. Dokumentations-, Leerraumprüfungen und Originalbelege bleiben in externer Task-Evidenz erhalten; der Bericht übernimmt keine Secrets, rohen Payloads oder ungeprüften Logs. Die nachfolgenden Synchronisierungseinträge erhalten die Revisionshistorie und ihre Voraussetzungen zur Vorbereitungszeit.


**Historische Master-Integration:**

Framework-Master `3d7ac0666e924a1cb36118b3efa6a1e93e48c3be` ohne Umschreiben der PR-Historie zusammenführen. Die vorgelagerten Inventar-Szenarioattestierungen und Parser-Fuzzer erhalten, danach aktive Quellbindungen und Archiv regenerieren. Der gemeinsame native Aufzeichnungsvertrag umfasst 89 Quellen: Apache-Konfigurationsprobe und alle drei neuen vorgelagerten Parser-Fuzzer bleiben enthalten. Die Product-Fixture auf `361cdfca9b96a093cd7dbe2474de2b18ba26b199` pinnen; diese integriert den aktuellen Parent-Master und erhält den Apache-Resolver. Den Guard der privaten Diagnose-Action aktualisieren und die abgelöste Product-Fixture ausdrücklich ablehnen. Frische CI-, Cloud-0-neue-Issues-/Quality-Gate- und exakte Hostabnahme bleiben für die resultierenden Heads erforderlich.


**Synchronisierung der Product-Metadaten:** Parent-Master wurde durch den reinen Metadaten-/Submodulupdate `e6006ddb5e086ef9d2e89e923cf5f04c795db94e` und den Dokumentations-/Policy-Update `4a3b358723a26f18ee67f11ecc1800019f7fc68d` fortgeführt. Ihre Integration in den Product-PR ergibt `d4d06a833d710fc15ebf01095945474f8bd49864`; die Apache- und Common-Quellbäume bleiben bytegleich zu `361cdfca9b96a093cd7dbe2474de2b18ba26b199`. Exakte Product-Fixture, privaten Diagnose-Guard, Workflow-Orakel und generierte unveränderliche Action-Rolle an diesen Nachfolger binden und die abgelöste Product-Fixture ablehnen. Diese Metadatensynchronisierung überträgt frühere Runtime-Claims nicht auf eine neue Revision; frische CI-, Cloud- und Hostqualifikation des aktuellen Heads bleiben erforderlich.

**Synchronisierung der Product-Quellen:** Parent-Master ergänzte anschließend eine Formatierungsassertion im Common-Kapazitätstest und SPDX-/Upstream-Kommentarköpfe in Apache und Common samt zusätzlicher Lint-Prüfung. Der Product-Kandidat `9fb3b786949cb0be92cdec9b49c2dfba3ae34d01` integriert Master `d53dff08949dcf5e73bbd01fad951eea8438b589`. Seine Quellhashes unterscheiden sich vom früheren Paar; dessen Runtime-, CI- und Cloud-Abnahme wird nicht übertragen.

**Synchronisierung der Product-Berichte:** Product-Nachfolger `6150f1825d34bb9c9d108df29e87aaa5c276d144` integriert Master `7c498c19b16e280bb7973491a25339b2e3f56f49`, der Berichtsaufbewahrung, Ignore-Regeln für generierte Ausgaben und eine Lint-Voraussetzung aktualisiert. Exakte Fixture, Diagnose-Guard und Workflow-Orakel an diesen Nachfolger binden; der Offline-Test lehnt die abgelöste Revision `9fb3b786949cb0be92cdec9b49c2dfba3ae34d01` ausdrücklich ab. Alle Argument-, Warnungs-, Zeitgrenzen- und Quellidentitätskontrollen erhalten. Die abgeschlossene r15-Abnahme bleibt an ihre ursprünglichen P5-/F4-Revisionen gebunden; kein Runtime-, CI- oder Cloud-Ergebnis wird auf diesen Nachfolger umetikettiert. Für die resultierenden exakten Heads bleibt eine frische Qualifikation erforderlich.

**Weiterer Master-Abgleich:** Framework-Master `5e2dfc171db9b382b40ca764aff9ff19c7bcd256` ist integriert, dessen HAProxy-Runtime-Quellleser erhalten; die zwei konfliktbehafteten Inventar-/Archivausgaben wurden aus den kombinierten Quellen regeneriert. Der Ausführungsgraph bleibt unverändert. Product-Kandidat `050b50b7a5bf163738ce8ba652b3a4d0a6f0c08a` integriert Parent-Master `5e2199dc84c2848bf05251307acdb6b2c4b9a441` und eine Dokumentationsfortsetzung, die revisionsgebundene Abnahmen präzisiert. Exakte Fixture, Diagnose-Guard und Workflow-Orakel an ihn binden und die abgelöste Revision `8b668a00b5567fec1b86222e5283a3ea7da3227d` ablehnen. Bestehende Diagnosekontrollen und den getrennten Review-/Pin-Ablauf der unveränderlichen Action erhalten. Frühere native, CI- und Cloud-Abnahmen bleiben revisionsgebunden; die resultierenden exakten Heads benötigen eine frische Qualifikation.
