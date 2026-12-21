# Native Connector-Regressionstests

**Sprache:** [English](README.md) | Deutsch

Dieses Paket enthält extrahierte C-Selbsttestdefinitionen für die direkte
HAProxy-HTX-Anbindung. Sie prüfen native Bindungsfunktionen und ersetzen
keine Laufzeittests auf einem echten Host.

Ein ausdrücklich autorisierter Spezialtest wird mit lokalen Framework- und
Connector-Wurzeln ausgeführt:

    ON_DEMAND_TESTS=1 python connector_native_tests/run.py \
      --connector-root /absolut/Connector \
      --connector-revision <exact-commit-sha> \
      --test-root /absolut/Framework/connector_native_tests \
      --profile native-selftest \
      --target haproxy-modsecurity-binding \
      --output-root /absolut/ausgabe

Das Target benötigt ein kompatibles natives ModSecurity-SDK. Das aktive
No-CRS-Host-Gate ist davon getrennt.
