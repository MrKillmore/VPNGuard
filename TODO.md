# TODO VpnGuard

Aufgaben mit `- [ ]` eintragen und mit `- [x]` abhaken. Erledigtes bleibt unten im Abschnitt „Erledigt“ stehen.

## Offen


- [ ] Dienst im Vordergrund testen (`VpnGuard.exe console`), Notausgang `unlock` bereithalten
- [ ] Dienst installieren und prüfen (`install`, `status`)
- [ ] Verhalten testen: VPN aktiv, Firmennetz, gesperrter Zustand
- [ ] Zustandswechsel wird zu langsam erkannt: Ursache eingrenzen und verkürzen
  - [ ] Ist-Zeiten messen (Ereignisprotokoll, Quelle `VpnGuard`: Zeit zwischen Netzwechsel und „GESPERRT“/„FREI“)
  - [ ] Test mit `RecheckSeconds` 10, `Probe.Retries` 2, `Probe.TimeoutSeconds` 2
  - [x] Windows-Events nutzen (`NotifyIpInterfaceChange`, `NotifyUnicastIpAddressChange`, `NotifyRouteChange2`), Entprellung 300 ms; der Takt bleibt nur für stille Ausfälle
  - [ ] Events testen: VPN trennen/verbinden, Kabel ziehen/stecken, WLAN wechseln, Zeiten im Ereignisprotokoll prüfen
  - [ ] Optional im Code: Pause zwischen den Probe-Versuchen und Entprell-Zeit (`GuardWorker.cs`) verkürzen

## Erledigt

- [x] Open-Source-Lizenz (MIT): `LICENSE` angelegt, in README und `.csproj` eingetragen
- [x] Git-Historie bereinigt (Firmenwerte entfernt), Firmen-Remote entfernt, Repo auf GitHub veröffentlicht
- [x] Git-Repo angelegt
- [x] Git-Benutzer global gesetzt, `core.sshCommand` auf Windows-OpenSSH
- [x] `.gitignore` für Visual Studio
- [x] `appsettings.json` lokal und ignoriert, `appsettings.example.json` als Vorlage
- [x] Duplikate entfernt (README, appsettings im Root)
- [x] Paket `Microsoft.Extensions.Hosting.WindowsServices` auf 10.0.16, Publish-Profil auf `net10.0`
