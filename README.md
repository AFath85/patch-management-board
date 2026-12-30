# Patchportal

Internes Web-Portal für Inventar, Fernzugriff und Patch-/Schwachstellenmanagement der eigenen Server.
Läuft als Docker-Compose-Stack in einer AlmaLinux-10-VM auf Proxmox und ist nur aus dem internen Netz erreichbar.

**Installation:** siehe [docs/INSTALLATION.md](docs/INSTALLATION.md)

## Funktionen (MVP, Stufe 1)

- **Anmeldung über Microsoft Entra ID** (OpenID Connect mit PKCE), Rollen *Leser*, *Admin*, *Owner* über App-Rollen,
  MFA/Conditional Access greift wie bei jeder M365-App. Sitzung max. 8 h, Leerlauf 30 min.
- **Systeminventar:** Systeme per IP oder DNS-Name anlegen, SSH/RDP freischalten, Schutzbedarf und Internet-Erreichbarkeit pflegen.
- **Web-SSH und RDP im Browser** über Apache Guacamole 1.6. Guacamole hat keinen eigenen Login: Das Portal erzeugt pro
  Verbindung ein verschlüsseltes, 60 Sekunden gültiges Einmal-Token (Erweiterung *Encrypted JSON Authentication*).
  Sitzungen werden aufgezeichnet (abschaltbar).
- **Zugangsdaten pro User**, verschlüsselt mit AES-256-GCM und eigenem Datenschlüssel je Eintrag (Envelope-Encryption).
  User-ID, System und Protokoll sind kryptografisch gebunden. Zugangsdaten gehen nie an den Browser zurück.
- **Täglicher Patch- und CVE-Scan** (Standard 02:00 Uhr) per SSH mit technischem Scan-Konto, agentenlos:
  - Debian/Ubuntu: ausstehende Updates aus `apt`, CVE-Zuordnung über die Distro-Advisories in OSV.dev.
    Es zählen nur CVEs, die das verfügbare Update tatsächlich behebt (Versionsvergleich wie dpkg).
  - RHEL/Rocky/Alma/Oracle Linux: `dnf updateinfo` liefert CVEs und Hersteller-Einstufung direkt.
  - Anreicherung mit CISA KEV, FIRST EPSS und CVSS (Advisory, sonst NVD).
  - Vergleich mit dem Vortag: neue, offene und behobene Findings, Neustart-Bedarf, nicht erreichbare Systeme.
- **Priorisierung und Fristen** nach dem Konzept (KEV, CVSS, EPSS, Zuschlag für Internet/Schutzbedarf „sehr hoch“).
- **Mail an die IT** nach jedem Tageslauf (Microsoft Graph oder SMTP) und **Sofortmeldung**, wenn eine CVE auf einem
  eigenen System neu in den KEV-Katalog kommt (stündliche Prüfung).
- **Dashboard:** offene Findings je Priorität, überfällige Fristen, Neustart nötig, nicht gescannte Systeme,
  Verlauf über 90 Tage, Top-CVEs.
- **Patch-Steuerung pro System (Stufe 3, Teil 1):** Patch-Klasse *unkritisch / kritisch / manuell*, Wartungsfenster,
  Umfang (nur Sicherheitsupdates oder alle), Neustart-Regel, Freigabepflicht, Proxmox-Snapshot (VMID),
  Zusatzschritte (Firewall öffnen, VMware-VMs suspendieren mit verschlüsseltem VM-Passwort, Nextcloud-Update) und Ankündigungs-Mailadressen. Wartungsfenster und
  Sperrzeiten (Change-Freeze) unter *Wartung*.
- **Systemgruppen:** gleichartige Systeme unter *Gruppen* oder direkt beim Anlegen zusammenfassen. Patch-Klasse, Fenster,
  Umfang, Neustart, Freigabe und Ankündigung gelten dann für die ganze Gruppe, einzelne Systeme können abweichen.
  „Gruppe jetzt patchen“ plant für alle bereiten Mitglieder einen Lauf ein.
- **Patchen per Ansible:** „Jetzt patchen“ (Owner, mit Begründung) und automatische Läufe für unkritische Systeme im
  Wartungsfenster. Optional Proxmox-Snapshot vorher (wird nach 7 Tagen gelöscht, höchstens zwei pro VM), Neustart je nach Einstellung,
  Prüfung auf neu ausgefallene Dienste, Nachscan, Ergebnis-Mail, Protokoll mit SHA-256-Prüfsumme unter *Patchläufe*.
  Ankündigungs-Mails an betroffene Nutzer vor dem Fenster.
- **Ansible-Konfiguration:** Owner sehen und ändern unter *Ansible* das Playbook und die Einstellungen der Patchläufe.
  Prüfung vor dem Speichern, Versionen mit Vergleich und Wiederherstellung, Audit-Eintrag. Automatische Läufe nutzen ein
  geändertes Playbook erst nach einem erfolgreichen, von Hand gestarteten Lauf.
- **Snapshots:** Übersicht aller Proxmox-Snapshots der eingetragenen VMs, einzeln löschbar (Owner, mit Audit-Eintrag).
- **Live-Stand:** Das Dashboard zeigt unter *Aktuelle Vorgänge*, was gerade läuft oder wartet. Die Patchlauf-Seite zeigt
  aktuellen Schritt, Fortschritt pro VM beim Suspendieren und das mitlaufende Protokoll.
- **Patch-Historie als ISMS-Nachweis:** Der Scan liest durchgeführte Updates ein, auch solche außerhalb des Portals
  (Debian/Ubuntu: `/var/log/apt/history.log`; RHEL-Familie: Vergleich der rpm-Paketliste mit dem vorigen Scan).
  Pro Änderung: Zeitpunkt, Paket, Version alt/neu, Auslöser, Befehl und die dadurch behobenen CVEs.
  CSV-Export pro System oder für alle Systeme, mit Zeitraum.
- **Audit-Log pro System:** Anmeldungen, Änderungen (alt/neu), Speichern und Entschlüsseln von Zugangsdaten, Sitzungen,
  Scans, Mails, manuelle Vermerke. Nur anfügbar (Datenbank-Trigger), Hash-Kette mit Prüffunktion, CSV-Export.

## Architektur

```
Browser ──HTTPS──> Caddy (TLS, IP-Filter)
                     ├── /            -> portal   (FastAPI, Jinja)   ─┐
                     └── /guacamole/  -> guacamole (Web-App) -> guacd ├─> Zielsysteme (SSH 22 / RDP 3389)
                                         worker (Zeitplan, Aufträge) ─┘
                                         postgres (alle Daten)
```

| Dienst | Image | Aufgabe |
|---|---|---|
| `caddy` | caddy:2.10 | TLS, Security-Header, Zugriff nur aus erlaubten Netzen |
| `portal` | eigenes (Python 3.13, FastAPI) | Weboberfläche, Login, Inventar, Zugangsdaten, Audit |
| `worker` | eigenes | täglicher Scan, KEV-Prüfung, Mails, Auftragswarteschlange |
| `db` | postgres:16 | Datenbank |
| `guacamole`, `guacd` | guacamole 1.6.0 | Web-SSH/RDP |

Die Auftragswarteschlange (`jobs`) ist die Grundlage für die spätere Stufe 3 (One-Click-Patching per Ansible,
vorher Proxmox-Snapshot): Ein Patch-Auftrag wird dort eingereiht, vom Worker ausgeführt und mit vollständiger Ausgabe protokolliert.

## Annahmen (bitte prüfen)

Diese Punkte sind im MVP bewusst so gelöst und lassen sich ändern:

1. **Schlüssel für Zugangsdaten** kommt aus der Umgebungsvariable `CREDENTIAL_MASTER_KEY` statt aus OpenBao/Vault.
   Für 12 Systeme und wenige Admins ist das vertretbar; die Schnittstelle `KeyWrapper` in `app/crypto.py` ist für OpenBao vorbereitet.
2. **Worker mit APScheduler und Datenbank-Warteschlange** statt Celery/Redis: ein Dienst weniger, reicht für 12 Systeme.
3. **Priorisierungsregeln und Fristen** wie im Konzept (kritisch 72 h, hoch 7 Tage, mittel 30 Tage). Ohne CVSS gilt die
   Hersteller-Einstufung, ohne beides „mittel“. Der Zuschlag (Internet oder Schutzbedarf „sehr hoch“) hebt einmalig um eine Stufe.
4. **Scan-Konto** mit SSH-Schlüssel; `sudo` nur für das Aktualisieren der Paketlisten.
5. **SSH-Hostschlüssel per Trust on first use:** Der erste Scan merkt sich den Fingerabdruck, Abweichungen stoppen den Scan.
6. **RDP:** Zertifikatsprüfung standardmäßig aus (`GUAC_RDP_IGNORE_CERT=true`), weil interne Server meist selbstsignierte Zertifikate haben.
7. **Mail über Graph** mit derselben App-Registrierung wie der Login, auf ein Absender-Postfach beschränkt.
8. **Kein lokales Notfallkonto** im MVP. Fällt Entra ID aus, bleibt der direkte SSH-Zugang zu den Systemen.

## Grenzen des MVP

- **Windows wird noch nicht gescannt** (Stufe 2, WinRM + MSRC). Windows-Systeme können angelegt und per RDP genutzt werden.
- Debian/Ubuntu-Binärpakete werden über ihr Quellpaket mit der installierten Binärversion bei OSV abgefragt; bei
  Binary-NMUs (`+b1`) kann das minimal abweichen.
- Fedora mit dnf 5, SUSE und Alpine werden als „nicht unterstützt“ gemeldet.
- Interaktive Sitzungen werden aufgezeichnet, aber nicht in einzelne Befehle zerlegt. Ende einer Sitzung wird nicht protokolliert.
  Eine Wiedergabe der Aufzeichnungen im Portal fehlt noch (Dateien liegen im Volume `recordings`).
- Getestet: Unit-Tests, kompletter Compose-Stack mit Scan und Web-SSH gegen ein Ubuntu-24.04-System.
  Nicht live getestet: Entra-Login, Graph-Mailversand, OSV/EPSS/NVD-Abrufe (in der Testumgebung nicht erreichbar) und RHEL-Systeme.

## Entwicklung

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest            # Tests, nutzen SQLite und AUTH_MODE=dev
```

Lokal ohne Entra ID: `AUTH_MODE=dev` in `.env` zeigt eine Test-Anmeldung mit Rollenauswahl. **Nie produktiv verwenden.**

| Ordner | Inhalt |
|---|---|
| `app/main.py` | Routen der Weboberfläche |
| `app/auth.py` | Entra-ID-Login, Rollen, CSRF |
| `app/crypto.py` | Verschlüsselung der Zugangsdaten |
| `app/guacamole.py` | Token für Guacamole |
| `app/scanner/` | SSH-Scan, CVE-Zuordnung, Anreicherung, Scan-Ablauf |
| `app/patching/` | Patchläufe, Ansible-Konfiguration und ihre Prüfung, Proxmox-Snapshots |
| `app/worker.py` | Zeitplan und Auftragswarteschlange |
| `app/mailer.py` | Tagesbericht und KEV-Sofortmeldung |
| `migrations/` | Alembic-Migrationen (inkl. Audit-Trigger) |
| `deploy/` | Caddyfile, Entrypoint, Skript für Geheimnisse |
