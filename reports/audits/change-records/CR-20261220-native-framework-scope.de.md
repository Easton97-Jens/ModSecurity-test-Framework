# Nativer Connector-Umfang des Frameworks

**Sprache:** [English](CR-20261220-native-framework-scope.md) | Deutsch

Das aktive No-CRS-Profil, Inventar, die Konfigurationsreferenz, extrahierbare
native Tests und die CI-Aktion wählen nun Apache, NGINX, HAProxy HTX und
gepatchtes lighttpd. Die übliche HAProxy-Komponentenvorbereitung verlangt
kein SPOA-Binary mehr. Capabilities- und Dokumentationschecks nutzen vier Hosts.

Das ausgewählte With-CRS/No-MRTS-Gate verlangt zwei echte native Receipts:
Apache und gepatchtes lighttpd. NGINX und HAProxy HTX werden bis zur
Qualifikation ihrer nativen CRS-Belege als blockiert ausgewiesen. Die
Zusammenfassung enthält 16 Zeilen: 2 bestanden, 4 blockiert,
10 nicht ausgeführt. Historische Spezialtest-Fixtures bleiben außerhalb
des aktiven Gates und verlangen eine ausdrückliche On-Demand-Auswahl.

Lokale Prüfungen: Secrets-Scans für geänderte Dateien und aktive
Inventarquellen, vollständige Zulassung des aktiven Inventars,
Python-Workflow-Vertrag, Vier-Host-Capabilities, No-CRS-Dokumentation,
CRS-Matrix-Semantik, Syntax und git diff --check. Ein Spezialtest auf
echten Hosts wurde nicht ausgeführt.
