# Installationsanleitung Patchportal

Diese Anleitung führt vom leeren Proxmox-Host bis zum ersten Scan. Rechne mit ein bis zwei Stunden.
Platzhalter wie `patchportal.firma.local` oder `192.168.10.50` durch eigene Werte ersetzen.

**Inhalt**

1. [Voraussetzungen](#1-voraussetzungen)
2. [VM auf Proxmox anlegen](#2-vm-auf-proxmox-anlegen)
3. [Debian vorbereiten und Docker installieren](#3-debian-vorbereiten-und-docker-installieren)
4. [App-Registrierung in Entra ID](#4-app-registrierung-in-entra-id)
5. [Mailversand über Exchange Online](#5-mailversand-über-exchange-online)
6. [Portal konfigurieren und starten](#6-portal-konfigurieren-und-starten)
7. [Scan-Konto auf den Zielsystemen](#7-scan-konto-auf-den-zielsystemen)
8. [Erste Schritte im Portal](#8-erste-schritte-im-portal)
9. [Betrieb: Sicherung, Updates, Notfall](#9-betrieb-sicherung-updates-notfall)
10. [Fehlersuche](#10-fehlersuche)

---

## 1. Voraussetzungen

| Was | Wofür |
|---|---|
| Proxmox VE mit freien Ressourcen (2 vCPU, 4 GB RAM, 32 GB Disk) | VM für den Docker-Stack |
| Feste IP für die VM im Admin-/Management-Netz, DNS-Eintrag (z. B. `patchportal.firma.local`) | Aufruf im Browser |
| Rolle *Anwendungsadministrator* (oder höher) in Entra ID | App-Registrierung, App-Rollen |
| Rolle *Exchange-Administrator* | Mailversand auf ein Postfach beschränken |
| Ein Postfach oder freigegebenes Postfach als Absender, z. B. `patchportal@firma.de` | Tagesbericht |
| Root- bzw. sudo-Zugang auf den Linux-Zielsystemen | Scan-Konto einrichten |

**Netzwerk-Freigaben der VM**

| Richtung | Ziel | Port | Zweck |
|---|---|---|---|
| eingehend | aus den Admin-Netzen | 443 (80 nur für Umleitung) | Weboberfläche |
| ausgehend | Zielsysteme | 22 (SSH), 3389 (RDP) | Scan und Web-Terminal |
| ausgehend | `login.microsoftonline.com`, `graph.microsoft.com` | 443 | Anmeldung, Mail |
| ausgehend | `api.osv.dev` | 443 | CVE-Zuordnung für Debian/Ubuntu |
| ausgehend | `www.cisa.gov`, ersatzweise `raw.githubusercontent.com` | 443 | KEV-Katalog |
| ausgehend | `api.first.org` | 443 | EPSS-Werte |
| ausgehend | `services.nvd.nist.gov` | 443 | CVSS, falls das Advisory keinen Wert liefert |
| ausgehend (nur bei Installation/Update) | Docker Hub, PyPI, Debian-Spiegel, `download.docker.com` | 443 | Images und Pakete |

Die Zielsysteme selbst brauchen wie bisher Zugriff auf ihre Paketquellen, das Portal lädt keine Updates für sie herunter.

## 2. VM auf Proxmox anlegen

1. Debian-ISO in Proxmox hochladen: *Datacenter → Storage (z. B. local) → ISO Images → Download from URL*,
   aktuelles Debian 13 „trixie“ netinst-Image (amd64).
2. *Create VM*:
   - **General:** Name `patchportal`, ggf. eigener Pool/Tag „management“.
   - **OS:** Debian-ISO, Typ Linux 6.x.
   - **System:** Machine `q35`, BIOS `OVMF (UEFI)` mit EFI-Disk, *Qemu Agent* aktivieren.
   - **Disks:** 32 GB, Bus `VirtIO SCSI single`, *Discard* an (bei SSD/Thin-Storage).
   - **CPU:** 2 Kerne, Typ `host`.
   - **Memory:** 4096 MB.
   - **Network:** Bridge des Admin-Netzes, ggf. VLAN-Tag, Modell `VirtIO`, *Firewall* an.
3. Debian minimal installieren: keine Desktop-Umgebung, nur *SSH server* und *Standard-Systemwerkzeuge*.
   Feste IP vergeben (oder DHCP-Reservierung).
4. Nach der Installation: `apt install qemu-guest-agent && systemctl enable --now qemu-guest-agent`.
5. **Sicherung:** VM in einen Proxmox-Backup-Server-Job aufnehmen (täglich, Modus *Snapshot*).
6. **Optional, empfohlen:** Proxmox-Firewall für die VM: eingehend nur 443/80 aus den Admin-Netzen und 22 vom eigenen Admin-PC.

> Warum VM und nicht LXC: Docker läuft in LXC-Containern nur mit Einschränkungen (Nesting, AppArmor). Eine VM ist robuster und sauber zu sichern.

## 3. Debian vorbereiten und Docker installieren

Als root auf der VM:

```bash
apt update && apt full-upgrade -y
apt install -y ca-certificates curl git unattended-upgrades openssl
dpkg-reconfigure -plow unattended-upgrades   # automatische Sicherheitsupdates für die VM selbst

# Docker Engine aus dem offiziellen Repository
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  > /etc/apt/sources.list.d/docker.list
apt update
apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
docker run --rm hello-world
```

Falls euer Netz ausgehend nur über einen Proxy ins Internet kommt, Proxy für Docker und apt eintragen (siehe Docker-Dokumentation „Configure the daemon to use a proxy“).

## 4. App-Registrierung in Entra ID

Im [Microsoft Entra Admin Center](https://entra.microsoft.com):

### 4.1 App registrieren

1. *Identity → Applications → App registrations → New registration*
   - Name: `Patchportal`
   - Supported account types: *Accounts in this organizational directory only (Single tenant)*
   - Redirect URI: Plattform **Web**, `https://patchportal.firma.local/auth/callback`
2. Auf der Übersichtsseite notieren: **Application (client) ID** und **Directory (tenant) ID**.
3. *Authentication*: unter *Front-channel logout URL* `https://patchportal.firma.local/abgemeldet` eintragen.
   *Implicit grant* bleibt komplett aus.
4. *Certificates & secrets → Client secrets → New client secret*, Laufzeit z. B. 12 Monate.
   Den **Wert** sofort kopieren (wird nur einmal angezeigt). Ablaufdatum im Kalender vormerken.

### 4.2 App-Rollen anlegen

*App roles → Create app role*, dreimal, jeweils *Allowed member types: Users/Groups*:

| Display name | Value | Beschreibung |
|---|---|---|
| Patchportal Leser | `Portal.Reader` | Dashboard, Findings und Audit-Log lesen |
| Patchportal Admin | `Portal.Admin` | zusätzlich eigene Zugangsdaten, Verbinden, Scan anstoßen, Vermerke |
| Patchportal Owner | `Portal.Owner` | zusätzlich Systeme anlegen, ändern, löschen |

Die **Values** müssen exakt so lauten, das Portal prüft sie.

### 4.3 Zugriff auf Gruppen beschränken

1. *Identity → Applications → Enterprise applications → Patchportal → Properties*:
   **Assignment required?** auf *Yes* stellen.
2. *Users and groups → Add user/group*: Gruppen (z. B. `GG-Patchportal-Admins`) mit der passenden Rolle zuweisen.
   Gruppenzuweisung erfordert Entra ID P1 (in M365 E5 enthalten).
3. Wer keine Rolle hat, kommt nicht ins Portal; der Versuch wird im Audit-Log protokolliert.

### 4.4 Conditional Access (empfohlen)

*Protection → Conditional Access → New policy*: Zielressource *Patchportal*, Bedingung alle Benutzer der Gruppe,
Gewährung **MFA erforderlich** und ggf. **konformes Gerät**. Optional Sitzungs-Anmeldefrequenz 8 Stunden.

Keine zusätzlichen API-Berechtigungen nötig: Für die Anmeldung reichen `openid` und `profile`, die automatisch angefragt werden.

## 5. Mailversand über Exchange Online

Das Portal versendet per Microsoft Graph als Anwendung. Damit die App **nur** als das Absender-Postfach senden darf,
wird die Berechtigung über *RBAC for Applications* in Exchange Online vergeben und **nicht** als Graph-Berechtigung in Entra
(eine Entra-Berechtigung `Mail.Send` würde für alle Postfächer gelten).

In PowerShell mit dem Modul `ExchangeOnlineManagement`:

```powershell
Connect-ExchangeOnline

# Werte aus Entra: Application (client) ID und die Object ID der Enterprise Application (nicht der App-Registrierung!)
$AppId    = "<Application (client) ID>"
$ObjectId = "<Object ID der Enterprise Application>"

New-ServicePrincipal -AppId $AppId -ObjectId $ObjectId -DisplayName "Patchportal"
New-ManagementScope -Name "Patchportal-Absender" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'patchportal@firma.de'"
New-ManagementRoleAssignment -App $AppId -Role "Application Mail.Send" -CustomResourceScope "Patchportal-Absender"

# Prüfen (Ergebnis "InScope: True")
Test-ServicePrincipalAuthorization -Identity $AppId -Resource "patchportal@firma.de"
```

Änderungen können bis zu zwei Stunden brauchen, bis sie greifen. Referenz: [Role Based Access Control for Applications in Exchange Online](https://learn.microsoft.com/Exchange/permissions-exo/application-rbac).

**Variante eigenes SMTP-Relay:** `MAIL_MODE=smtp` und `SMTP_*` in `.env` setzen, Abschnitt 5 entfällt.

**Variante zweite App:** Wer Login und Mail trennen möchte, legt eine zweite App-Registrierung nur für den Mailversand an
und trägt sie in `MAIL_CLIENT_ID`/`MAIL_CLIENT_SECRET` ein.

## 6. Portal konfigurieren und starten

```bash
mkdir -p /opt && cd /opt
git clone https://github.com/AFath85/patch-management-board.git patchportal
cd patchportal

cp .env.example .env
chmod 600 .env
./deploy/generate-secrets.sh          # Ausgabe in .env bei den leeren Geheimnis-Feldern eintragen
nano .env                             # Hostname, Entra-Werte, Mail-Werte eintragen

# SSH-Schlüssel für das Scan-Konto erzeugen
ssh-keygen -t ed25519 -N "" -C "patchscan@patchportal" -f secrets/scan_ed25519
chown 10001:10001 secrets/scan_ed25519       # Benutzer im Container
chmod 600 secrets/scan_ed25519
cat secrets/scan_ed25519.pub                 # wird in Schritt 7 auf die Zielsysteme verteilt

docker compose up -d --build
docker compose ps
docker compose logs -f portal worker         # Strg+C beendet die Anzeige
```

Wichtige Werte in `.env`:

| Variable | Bedeutung |
|---|---|
| `PORTAL_HOSTNAME`, `PUBLIC_BASE_URL` | DNS-Name; muss zur Redirect-URI in Entra passen |
| `ALLOWED_NETWORKS` | Netze mit Zugriff, z. B. `10.10.0.0/24 192.168.50.0/24` |
| `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET` | aus Schritt 4 |
| `CREDENTIAL_MASTER_KEY` | Hauptschlüssel für gespeicherte Zugangsdaten. **Sicher aufbewahren** (siehe Abschnitt 9) |
| `SCAN_CRON` | Zeitpunkt des täglichen Scans, Standard 02:00 Uhr; die Mail geht direkt danach raus |
| `MAIL_FROM`, `MAIL_TO` | Absender-Postfach und Verteiler der IT (mehrere mit Komma) |
| `DUE_HOURS_*` | Fristen je Priorität, an die Patch-Richtlinie anpassen |

### TLS-Zertifikat

- **Standard:** Caddy erzeugt mit `tls internal` eine eigene kleine CA. Das Root-Zertifikat liegt im Container unter
  `/data/caddy/pki/authorities/local/root.crt` und muss per GPO/Intune auf den Admin-PCs als vertrauenswürdig verteilt werden:
  `docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./patchportal-root.crt`
- **Mit interner PKI:** Zertifikat und Schlüssel nach `certs/portal.crt` und `certs/portal.key` legen und in `deploy/Caddyfile`
  die Zeile `tls internal` durch `tls /certs/portal.crt /certs/portal.key` ersetzen. Danach `docker compose restart caddy`.

## 7. Scan-Konto auf den Zielsystemen

Der tägliche Scan nutzt **ein technisches Konto** mit SSH-Schlüssel und minimalen Rechten, nie persönliche Zugangsdaten.
Auf jedem Linux-System als root (IP der Portal-VM anpassen):

```bash
PORTAL_IP=192.168.10.50
PUBKEY='ssh-ed25519 AAAA... patchscan@patchportal'     # Inhalt von secrets/scan_ed25519.pub

useradd --system --create-home --shell /bin/bash patchscan
install -d -m 700 -o patchscan -g patchscan /home/patchscan/.ssh
echo "from=\"$PORTAL_IP\",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty $PUBKEY" \
  > /home/patchscan/.ssh/authorized_keys
chown patchscan:patchscan /home/patchscan/.ssh/authorized_keys
chmod 600 /home/patchscan/.ssh/authorized_keys
```

**sudo-Regeln** (nur das Aktualisieren der Paketlisten braucht root):

Debian / Ubuntu:
```bash
echo 'patchscan ALL=(root) NOPASSWD: /usr/bin/apt-get update -qq' > /etc/sudoers.d/patchscan
chmod 440 /etc/sudoers.d/patchscan && visudo -c
```

RHEL, Rocky, Alma, Oracle Linux (dnf 4, Paket `dnf-utils` bzw. `yum-utils` für `needs-restarting`):
```bash
cat > /etc/sudoers.d/patchscan <<'EOF'
patchscan ALL=(root) NOPASSWD: /usr/bin/dnf -q --refresh check-update, /usr/bin/dnf -q updateinfo list --with-cve --available, /usr/bin/needs-restarting -r
EOF
chmod 440 /etc/sudoers.d/patchscan && visudo -c
```

Ohne sudo geht es auch (`SCAN_USE_SUDO=false`): Dann wertet der Scan den Stand der Paketlisten aus, den das System selbst
zuletzt geladen hat (z. B. durch `unattended-upgrades` oder `dnf-automatic`).

Test von der Portal-VM aus:
```bash
docker compose exec worker sh -c 'python - <<EOF
import asyncio; from app.scanner.linux import scan_host
r = asyncio.run(scan_host("192.168.10.21", 22, "patchscan", "/run/secrets/scan_ssh_key"))
print(r.os_name, len(r.updates), "Updates", r.warnings)
EOF'
```

## 8. Erste Schritte im Portal

1. `https://patchportal.firma.local` öffnen und mit dem M365-Konto anmelden (Rolle *Owner* nötig zum Anlegen).
2. *Systeme → System anlegen*: Name, IP, Betriebssystem-Familie, SSH/RDP freischalten, Schutzbedarf,
   ob aus dem Internet erreichbar.
3. Im System unter *Meine Zugangsdaten* eigenen Benutzer mit Passwort oder privatem SSH-Schlüssel hinterlegen.
   Diese Daten sind nur für den eigenen Login nutzbar.
4. *SSH verbinden* öffnet das Terminal in einem neuen Fenster. Jede Verbindung steht im Audit-Log und wird aufgezeichnet
   (Volume `recordings`, siehe Hinweise unten).
5. *Jetzt scannen* stößt einen Scan an; das Ergebnis erscheint nach ein bis zwei Minuten. Beim ersten Scan lernt das Portal
   den SSH-Hostschlüssel des Systems (Trust on first use). Ändert er sich später, bricht der Scan ab und meldet das.
6. Unter *Scans* lässt sich der Tagesbericht testweise sofort versenden.

**Hinweis Aufzeichnungen:** Guacamole legt pro Sitzung eine Aufzeichnung (und bei SSH zusätzlich ein Text-Typescript) im
Docker-Volume `recordings` ab. Speicherdauer festlegen (z. B. 90 Tage) und Mitarbeitende bzw. Betriebsrat informieren.
Abschalten mit `GUAC_RECORDING_ENABLED=false`. Löschen alter Aufzeichnungen z. B. per Cronjob auf der VM:
`docker run --rm -v patchportal_recordings:/r alpine find /r -type f -mtime +90 -delete`.

## 9. Betrieb: Sicherung, Updates, Notfall

**Sicherung**
- Die VM ist im PBS-Job (Abschnitt 2).
- Zusätzlich täglicher Datenbank-Dump, z. B. per Cron auf der VM:
  ```bash
  0 1 * * * cd /opt/patchportal && docker compose exec -T db pg_dump -U patchportal -Fc patchportal > /var/backups/patchportal-$(date +\%a).dump
  ```
- **`CREDENTIAL_MASTER_KEY` getrennt sichern** (Passwort-Tresor und versiegelter Notfallumschlag). Ohne ihn sind alle
  gespeicherten Zugangsdaten unbrauchbar. Wer ihn und die Datenbank hat, kann die Zugangsdaten entschlüsseln.
  Root-Zugriff auf die VM daher auf wenige Personen beschränken.

**Updates des Portals**
```bash
cd /opt/patchportal
git pull
docker compose pull          # Caddy, PostgreSQL, Guacamole
docker compose up -d --build # Datenbank-Migrationen laufen beim Start automatisch
```

**Client-Secret erneuern:** neues Secret in Entra anlegen, in `.env` eintragen, `docker compose up -d`, altes Secret löschen.

**Prüfen der Audit-Kette:** *Audit-Log → Hash-Kette prüfen*. Die Datenbank verweigert zusätzlich jedes Ändern oder
Löschen von Audit-Einträgen per Trigger.

## 10. Fehlersuche

| Symptom | Ursache und Lösung |
|---|---|
| Anmeldung: „AADSTS50011 redirect URI mismatch“ | `PUBLIC_BASE_URL` und Redirect-URI in Entra müssen exakt übereinstimmen (https, kein Schrägstrich am Ende) |
| „Ihrem Konto ist keine Portal-Rolle zugewiesen“ | Gruppe/Benutzer in der Enterprise App einer App-Rolle zuweisen, neu anmelden |
| Scan: „SSH-Verbindung … fehlgeschlagen“ | Firewall, Port, `authorized_keys` (inkl. `from=`), Rechte des Schlüssels in `secrets/` |
| Scan: „apt-get update fehlgeschlagen (sudo-Regel prüfen)“ | sudoers-Zeile muss genau dem Befehl entsprechen; Scan läuft mit altem Stand weiter |
| Scan: „CVE-Zuordnung über OSV.dev fehlgeschlagen“ | VM erreicht `api.osv.dev` nicht; Updates sind erfasst, Findings bleiben unverändert |
| Scan: „SSH-Hostschlüssel … hat sich geändert“ | System neu installiert? Dann im System *zurücksetzen*. Sonst Vorfall prüfen! |
| Mail kommt nicht an | `docker compose logs worker`; bei Graph `Test-ServicePrincipalAuthorization` prüfen, bis zu 2 h Wartezeit |
| Web-Terminal bleibt schwarz | `docker compose logs guacd guacamole`; Ziel von der VM aus per Port erreichbar? Zugangsdaten korrekt? |
| Browser warnt vor dem Zertifikat | Caddy-Root-Zertifikat verteilen oder Zertifikat der internen PKI nutzen (Abschnitt 6) |
