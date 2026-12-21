# VpnGuard

> **Status: Beta.** Das Projekt ist in Entwicklung; Verhalten und Konfiguration können sich noch ändern.
> Nicht ohne Test und ohne Notausgang (`VpnGuard.exe unlock`) produktiv einsetzen.

Windows-Dienst, der ausgehenden Netzwerkverkehr sperrt, solange der Rechner weder per VPN verbunden
noch im Firmennetz ist. Eigenständige EXE (.NET 10, self-contained, Single-File), keine Runtime-Installation nötig.

## Lizenz

[MIT](LICENSE)

## Verhalten

| Zustand | Erkennung | Wirkung |
|---|---|---|
| VPN aktiv | Netzwerkschnittstelle mit Namen aus `VpnConnectionNames` ist verbunden | alles frei |
| Firmennetz | TLS-Handshake zum Probe-Host mit gültigem bzw. gepinntem Zertifikat | alles frei |
| sonst | – | ausgehend gesperrt bis auf die Ausnahmen |

Ausnahmen im gesperrten Zustand: Loopback, DHCP/DHCPv6/ICMPv6 (`AllowDhcp`), DNS (`AllowDns`),
die VPN-Gateways (alle Protokolle), `AdditionalAllowed` und das Probe-Ziel (nur Probe-Port).

Die Sperre sitzt direkt in der Windows Filtering Platform in einem eigenen Sublayer. Sie ist damit
unabhängig von der Netzwerkprofil-Erkennung (NLA), von lokalen Firewall-Regeln und vom GPO-Regel-Merging.
Die Filter sind persistent: Stürzt der Dienst ab oder wird er gestoppt, bleibt die Sperre bestehen.

Eingehender Verkehr wird nicht angefasst; dafür bleibt die Windows-Firewall zuständig.

## Build

```
dotnet publish src/VpnGuard.csproj -c Release
```

Ergebnis: `src/bin/Release/net10.0/win-x64/publish/VpnGuard.exe` und `appsettings.json`.
Die `appsettings.json` wird nicht in die EXE eingebettet und muss neben ihr liegen.

Die Konfiguration liegt lokal in `src/appsettings.json` (nicht im Git). Vorlage ist `src/appsettings.example.json`:
einmalig nach `src/appsettings.json` kopieren und anpassen. Fehlt die lokale Datei, liefert der Build die Vorlage aus.

## Installation (als Administrator)

```
VpnGuard.exe install      Dienst registrieren (Autostart) und starten
VpnGuard.exe status       Zustand anzeigen
VpnGuard.exe unlock       Notfall: Sperre sofort aufheben
VpnGuard.exe uninstall    Dienst entfernen und alle Filter löschen
VpnGuard.exe console      im Vordergrund ausführen (Test)
VpnGuard.exe help         Befehlsübersicht
```

Meldungen stehen im Ereignisprotokoll „Anwendung“, Quelle `VpnGuard`.
Änderungen an `appsettings.json` greifen nach einem Neustart des Dienstes.

## Konfiguration (`appsettings.json`, Abschnitt `VpnGuard`)

| Schlüssel | Bedeutung |
|---|---|
| `VpnConnectionNames` | Namen der Windows-VPN-Verbindung(en) |
| `VpnGateways` | VPN-Server als IP, CIDR oder Hostname; bleiben im gesperrten Zustand erreichbar (alle Protokolle) |
| `VpnRequiresProbe` | `true`: auch mit VPN erst frei, wenn der Probe-Host durch den Tunnel antwortet |
| `Probe.Host` | Hostname für SNI und Zertifikatsprüfung |
| `Probe.Address` | optionale feste IP (umgeht DNS) |
| `Probe.Port` | TLS-Port, Standard 443 |
| `Probe.PinnedSha256` | SHA-256-Fingerprints des Serverzertifikats oder der ausstellenden CA |
| `Probe.TimeoutSeconds` | Zeitlimit je Probe-Versuch in Sekunden, Standard 3 |
| `Probe.Retries` | Versuche, bevor ein freier Rechner gesperrt wird, Standard 3 |
| `AllowDhcp`, `AllowDns` | Basisdienste im gesperrten Zustand |
| `AdditionalAllowed` | weitere erlaubte Ziele, z. B. CRL-/OCSP-Server |
| `RecheckSeconds` | zyklische Prüfung zusätzlich zu den Netzwerk-Events, Standard 30 (mindestens 5) |
| `UnlockOnStop` | `true`: Sperre beim Dienst-Stopp aufheben (Standard: bleibt) |

Fingerprint eines Zertifikats ermitteln:

```
certutil -hashfile server.cer SHA256
```

## Hinweise

- Ohne `PinnedSha256` muss das Probe-Zertifikat zum `Probe.Host` passen und der Rechner der CA vertrauen.
  Mit Pin auf eine CA wird jedes Zertifikat dieser CA akzeptiert, unabhängig vom Hostnamen.
- Normale Benutzer können selbst eine VPN-Verbindung mit gleichem Namen zu einem fremden Server anlegen.
  `VpnRequiresProbe: true` schließt diese Lücke, setzt aber voraus, dass der Probe-Host durch den Tunnel erreichbar ist.
- `AllowDns: true` lässt DNS zu beliebigen Servern zu (theoretisch DNS-Tunneling). Wer das nicht will,
  trägt die Gateways als IP ein und setzt `AllowDns` auf `false`.
- Captive Portals (Hotel-WLAN) funktionieren im gesperrten Zustand nicht.
- Hostnamen (Gateways, Ausnahmen, Probe) werden bei jeder Prüfung neu aufgelöst. Schlägt die Auflösung fehl,
  gilt der letzte bekannte Stand aus `%ProgramData%\VpnGuard\dns-cache.json`.
- Lokale Administratoren können den Dienst und die Filter entfernen.
