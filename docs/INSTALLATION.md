# Installationsanleitung Patchportal

Diese Anleitung führt vom leeren Proxmox-Host bis zum ersten Scan. Rechne mit ein bis zwei Stunden.
Platzhalter wie `patchportal.firma.local` durch eigene Werte ersetzen. Die IP der Portal-VM (`192.168.6.78`) ist bereits eingetragen.

**Inhalt**

1. [Voraussetzungen](#1-voraussetzungen)
2. [VM auf Proxmox anlegen](#2-vm-auf-proxmox-anlegen)
3. [AlmaLinux vorbereiten und Docker installieren](#3-almalinux-vorbereiten-und-docker-installieren)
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
| ausgehend (nur bei Installation/Update) | Docker Hub, PyPI, AlmaLinux-Spiegel, `download.docker.com` | 443 | Images und Pakete |

Die Zielsysteme selbst brauchen wie bisher Zugriff auf ihre Paketquellen, das Portal lädt keine Updates für sie herunter.

## 2. VM auf Proxmox anlegen

Als Betriebssystem der VM dient **AlmaLinux 10** (Enterprise Linux, binärkompatibel zu RHEL 10, aktuell 10.3).

| | Empfehlung |
|---|---|
| vCPU | 2, CPU-Typ **`host`** (siehe Hinweis) |
| RAM | 4 GB |
| Disk | 32 GB, mit regelmäßigen RDP-Aufzeichnungen 50 bis 64 GB |
| Netzwerk | VirtIO, feste IP im Admin-/Management-Netz |

1. ISO in Proxmox hochladen: *Datacenter → Storage (z. B. local) → ISO Images → Download from URL*,
   aktuelles AlmaLinux-10-Image `AlmaLinux-10-latest-x86_64-minimal.iso` von [almalinux.org](https://almalinux.org/get-almalinux/).
2. *Create VM*:
   - **General:** Name `patchportal`, ggf. eigener Pool/Tag „management“.
   - **OS:** AlmaLinux-ISO, Typ Linux 6.x.
   - **System:** Machine `q35`, BIOS `OVMF (UEFI)` mit EFI-Disk, *Qemu Agent* aktivieren.
   - **Disks:** 32 GB, Bus `VirtIO SCSI single`, *Discard* an (bei SSD/Thin-Storage).
   - **CPU:** 2 Kerne, Typ **`host`**.
   - **Memory:** 4096 MB.
   - **Network:** Bridge des Admin-Netzes, ggf. VLAN-Tag, Modell `VirtIO`, *Firewall* an.
3. AlmaLinux installieren: Software-Auswahl **Minimal Install**, SELinux bleibt auf *Enforcing*.
   Feste IP vergeben (oder DHCP-Reservierung), Root-Login per SSH nur mit Schlüssel oder einen Admin-Benutzer mit sudo anlegen.
4. Nach der Installation: `dnf install -y qemu-guest-agent && systemctl enable --now qemu-guest-agent`.
5. **Sicherung:** VM in einen Proxmox-Backup-Server-Job aufnehmen (täglich, Modus *Snapshot*).
6. **Optional, empfohlen:** Proxmox-Firewall für die VM: eingehend nur 443/80 aus den Admin-Netzen und 22 vom eigenen Admin-PC.

> **Wichtig, CPU-Typ:** AlmaLinux 10 setzt in der Standard-Variante x86-64-v3 voraus (AVX2, ab etwa Intel Haswell bzw. AMD Zen).
> Der Proxmox-Standardtyp `x86-64-v2-AES` reicht dafür nicht, die Installation startet dann nicht. Mit `host` oder `x86-64-v3` klappt es.
> Für ältere CPUs gibt es die AlmaLinux-Variante `x86_64_v2`.

> Warum VM und nicht LXC: Docker läuft in LXC-Containern nur mit Einschränkungen. Eine VM ist robuster und sauber zu sichern.

## 3. AlmaLinux vorbereiten und Docker installieren

Als root auf der VM:

```bash
dnf -y upgrade
dnf -y install git openssl dnf-plugins-core dnf-automatic policycoreutils-python-utils

# Automatische Sicherheitsupdates für die VM selbst (nur Sicherheitsupdates, ohne Neustart)
sed -i 's/^upgrade_type.*/upgrade_type = security/; s/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf
systemctl enable --now dnf-automatic.timer

# Docker Engine aus dem offiziellen Repository (RHEL-Repository, passt für AlmaLinux)
dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo
dnf -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# SELinux-Unterstützung für Container einschalten (Container laufen dann im Typ container_t)
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'EOF'
{
  "selinux-enabled": true,
  "log-driver": "local"
}
EOF

systemctl enable --now docker
docker run --rm hello-world
```

Ist `podman` aus der Minimal-Installation vorhanden, stört es nicht. Das Portal ist aber nur mit Docker Engine und
Docker Compose getestet, nicht mit Podman.

**SELinux:** bleibt auf *Enforcing*. Die Datei `docker-compose.yml` hängt die eingebundenen Dateien (Caddyfile, Zertifikate,
Scan-Schlüssel) mit der Option `:z` ein, damit Docker sie für Container passend kennzeichnet. Liegen die Dateien wie hier
unter `/opt/patchportal`, ist sonst nichts zu tun. Prüfen mit `getenforce` (Ausgabe `Enforcing`) und bei Problemen
`ausearch -m avc -ts recent`.

**firewalld:** Docker trägt veröffentlichte Ports (443, 80) selbst in die Firewall ein und umgeht dabei die Regeln der
firewalld-Zone `public`. Eine Einschränkung auf Admin-Netze per firewalld greift für diese Ports also **nicht**. Deshalb
filtern zwei andere Stellen:

- **Caddy** lässt nur die Netze aus `ALLOWED_NETWORKS` in `.env` durch (Standard: private Adressbereiche).
- **Proxmox-Firewall** vor der VM (Schritt 2.6), eingehend nur 443/80 aus den Admin-Netzen.

Für SSH auf die VM selbst gilt firewalld normal, z. B. nur aus dem Admin-Netz:

```bash
firewall-cmd --permanent --zone=public --remove-service=ssh
firewall-cmd --permanent --zone=public --add-rich-rule='rule family="ipv4" source address="10.10.0.0/24" service name="ssh" accept'
firewall-cmd --reload
```

Falls euer Netz ausgehend nur über einen Proxy ins Internet kommt, Proxy in `/etc/dnf/dnf.conf` (`proxy=...`) und für Docker
eintragen (siehe Docker-Dokumentation „Configure the daemon to use a proxy“).

**Tipp:** Die Portal-VM selbst ist ein guter erster Testkandidat für den RHEL-Scan. Scan-Konto wie in Abschnitt 7
anlegen und die VM mit ihrer eigenen IP als System eintragen.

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
| Patchportal Owner | `Portal.Owner` | zusätzlich Systeme anlegen, ändern, löschen, patchen, Ansible-Konfiguration ansehen und ändern |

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
vi .env                               # Hostname, Entra-Werte, Mail-Werte eintragen

# SSH-Schlüssel für das Scan-Konto erzeugen
ssh-keygen -t ed25519 -N "" -C "patchscan@patchportal" -f secrets/scan_ed25519
chown 10001:10001 secrets/scan_ed25519       # Benutzer im Container
chmod 600 secrets/scan_ed25519
cat secrets/scan_ed25519.pub                 # wird in Schritt 7 auf die Zielsysteme verteilt

# SSH-Schlüssel für das Patch-Konto (Ansible) erzeugen – VOR dem ersten "docker compose up"
ssh-keygen -t ed25519 -N "" -C "patchadm@patchportal" -f secrets/patch_ed25519
chown 10001:10001 secrets/patch_ed25519
chmod 600 secrets/patch_ed25519
cat secrets/patch_ed25519.pub                # wird in Schritt 7b auf die Zielsysteme verteilt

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
PORTAL_IP=192.168.6.78
PUBKEY='ssh-ed25519 AAAA... patchscan@patchportal'     # Ausgabe von: cat /opt/patchportal/secrets/scan_ed25519.pub (auf der Portal-VM)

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

**Patch-Historie:** Auf Debian/Ubuntu liest der Scan `/var/log/apt/history.log` (und beim ersten Scan die rotierten
`history.log.*.gz`). Die Datei ist normalerweise für alle lesbar. Meldet der Scan „apt-Historie … nicht lesbar“, das
Scan-Konto in die Gruppe `adm` aufnehmen: `usermod -aG adm patchscan`. Auf der RHEL-Familie ist nichts zu tun: Der erste
Scan merkt sich die Paketliste, ab dem zweiten Scan erscheinen Änderungen in der Historie. Zeitangaben aus der
apt-Historie werden in der Zeitzone des Portals (`TZ`) interpretiert.

Ohne sudo geht es auch (`SCAN_USE_SUDO=false`): Dann wertet der Scan den Stand der Paketlisten aus, den das System selbst
zuletzt geladen hat (z. B. durch `unattended-upgrades` oder `dnf-automatic`).

Test von der Portal-VM aus (im Ordner `/opt/patchportal`, sonst findet `docker compose` die Konfiguration nicht):
```bash
cd /opt/patchportal
docker compose exec worker sh -c 'python - <<EOF
import asyncio; from app.scanner.linux import scan_host
r = asyncio.run(scan_host("192.168.10.21", 22, "patchscan", "/run/secrets/scan_ssh_key"))
print(r.os_name, len(r.updates), "Updates", r.warnings)
EOF'
```

## 7b. Patch-Konto und Snapshots (für das Patchen über das Portal)

Gepatcht wird mit einem **eigenen Konto `patchadm`**, getrennt vom Scan-Konto. Es braucht volle sudo-Rechte, weil
Paketinstallationen root erfordern. Der Schlüssel funktioniert nur von der IP der Portal-VM aus. Auf jedem System, das
über das Portal gepatcht werden soll, als root.

Den öffentlichen Schlüssel für `PUBKEY` zuerst **auf der Portal-VM** anzeigen und die komplette Zeile kopieren
(den Schlüssel selbst erzeugt Abschnitt 6):

```bash
cat /opt/patchportal/secrets/patch_ed25519.pub
```

Dann auf dem Zielsystem:

```bash
PORTAL_IP=192.168.6.78                                     # IP der Portal-VM
PUBKEY='ssh-ed25519 AAAA... patchadm@patchportal'           # Ausgabe von: cat /opt/patchportal/secrets/patch_ed25519.pub

id patchadm >/dev/null 2>&1 || useradd --system --create-home --shell /bin/bash patchadm
install -d -m 700 -o patchadm -g patchadm /home/patchadm/.ssh
echo "from=\"$PORTAL_IP\",no-port-forwarding,no-agent-forwarding,no-X11-forwarding $PUBKEY" \
  > /home/patchadm/.ssh/authorized_keys
chown patchadm:patchadm /home/patchadm/.ssh/authorized_keys
chmod 600 /home/patchadm/.ssh/authorized_keys
echo 'patchadm ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/patchadm
chmod 440 /etc/sudoers.d/patchadm && visudo -c
# Debian/Ubuntu: Python-Anbindung an apt, die Ansible braucht
command -v apt-get >/dev/null && apt-get install -y python3-apt
```

Test von der Portal-VM aus (IP des Zielsystems einsetzen):
`ssh -i /opt/patchportal/secrets/patch_ed25519 patchadm@<IP> 'sudo -n true && echo OK'`

**Ablauf eines Patchlaufs:** Hostschlüssel gegen den vom Scan gelernten Fingerabdruck prüfen → optional
Proxmox-Snapshot → Ansible (`app/ansible/patch.yml`): freien Platz prüfen, Updates einspielen (nur Sicherheit:
Debian/Ubuntu die Pakete aus dem Scan, RHEL `dnf --security`), Neustart je nach Einstellung, danach prüfen, ob Dienste
neu ausgefallen sind → Nachscan → Paketänderungen dem Lauf zuordnen → Mail an `MAIL_TO`. Das komplette Protokoll steht
mit SHA-256-Prüfsumme unter *Patchläufe*.

**Automatik:** Alle 5 Minuten prüft der Worker, ob für ein System mit Patch-Klasse *unkritisch*, ohne Freigabepflicht
und mit aktivem Wartungsfenster gerade ein Fenster offen ist (mindestens noch `PATCH_MIN_WINDOW_MINUTES`) und passende
Updates anstehen. Pro Fenster gibt es höchstens einen Lauf. Sperrzeiten werden beachtet. Tipp: Das Fenster etwas nach
dem täglichen Scan (`SCAN_CRON`, Standard 02:00) beginnen lassen, z. B. 03:00, damit der Lauf auf frischen Daten beruht.
Ankündigungen gehen an die beim System eingetragenen Adressen, sobald der Vorlauf erreicht ist.

**Nicht erreichbare Paketquellen (Debian/Ubuntu):** Der Lauf führt `apt-get update` aus. Antwortet eine Fremdquelle
nicht (z. B. eine veraltete Herstellerquelle), wird trotzdem gepatcht; der Lauf endet mit *Warnung* und nennt die Quelle.
Sind Quellen der Distribution nicht erreichbar (`PATCH_DISTRO_SOURCE_PATTERN`, Standard `ubuntu.com`/`debian.org`;
eigene Mirrors dort ergänzen) oder antwortet gar keine Quelle, bricht der Lauf ab, ohne etwas zu installieren.
Dauerhaft tote Quellen am besten in `/etc/apt/sources.list.d/` auskommentieren.

**Noch nicht automatisiert:** Bei *Nextcloud* wird nur das Betriebssystem gepatcht, die Nextcloud-Anwendung weiter
von Hand.

**VMware-Workstation-Hosts (Zusatzschritte „Firewall öffnen“ und „VMware-VMs suspendieren“):** Der Lauf ersetzt die
Skripte `firewall_allow.sh`, `vm_suspend_all.sh` und `firewall_block.sh` und läuft so ab:

1. Prüfen, ob `iptables`, `vmrun` und `vmware-modconfig` vorhanden sind (sonst Abbruch, nichts geändert).
2. Firewall öffnen: Das Portal setzt **eine eigene Regel** vorn in die OUTPUT-Kette
   (`-m comment --comment patchportal -j ACCEPT`). Die vorhandenen Regeln bleiben unangetastet, es wird **nichts
   dauerhaft gespeichert** (`netfilter-persistent save` wird nie aufgerufen). Zusätzlich startet ein systemd-Timer, der
   die Regel nach `PATCH_TIMEOUT_SECONDS` + 10 Minuten von selbst entfernt, falls das Portal die Verbindung verliert.
3. Neue RDP-Anmeldungen sperren (eigene REJECT-Regel für Port 3389, nur neue Verbindungen, ebenfalls nicht gespeichert).
4. Alle laufenden VMs mit `vmrun -T ws suspend` suspendieren. Verschlüsselte VMs (Eintrag `encryption.keySafe` in der
   `.vmx`, z. B. Win11 mit vTPM) bekommen das im System hinterlegte VM-Passwort (`-vp`). Die VMs werden einzeln
   nacheinander suspendiert, höchstens `PATCH_VM_SUSPEND_TIMEOUT_SECONDS` (600 s) pro VM und
   `PATCH_VM_SUSPEND_BUDGET_SECONDS` (2700 s) für alle zusammen. Läuft danach noch eine VM, wird **nicht gepatcht**.
   Das Budget muss deutlich kleiner als `PATCH_TIMEOUT_SECONDS` bleiben: Läuft das Gesamtlimit ab, wird Ansible hart
   beendet, und Schritt 7 entfällt (dann räumt erst der Sicherheits-Timer bzw. ein Neustart die Regeln ab).
5. Updates einspielen, bei Neustart-Regel *automatisch* neu starten.
6. Nach dem Neustart (oder wenn `vmmon`/`vmnet` nicht geladen sind) `vmware-modconfig --console --install-all`
   ausführen und prüfen, ob die Module geladen sind.
7. **Immer**, auch bei Fehlern: die beiden Portal-Regeln wieder entfernen. Nach einem Neustart sind sie ohnehin weg,
   weil der gespeicherte (gesperrte) Regelsatz geladen wird.

Die VMs werden nicht automatisch fortgesetzt. Die Zusammenfassung des Laufs (und die Ergebnis-Mail) nennt die
suspendierten VMs, damit die Nutzer Bescheid wissen.

Voraussetzungen auf dem Host:

- Patch-Konto `patchadm` wie oben, SSH von der Portal-IP muss durch die INPUT-Regeln erlaubt sein.
- Der **gespeicherte** Regelsatz ist der gesperrte Zustand (`firewall_block.sh` einmal ausführen). Doppelte Regeln
  aus früheren Läufen des Skripts lassen sich einmalig so entfernen:
  `iptables-save | awk '!/^-A/ || !seen[$0]++' | iptables-restore && netfilter-persistent save`
- Kernel-Header-Metapaket installiert (Debian `linux-headers-amd64`, Ubuntu `linux-headers-generic`), damit die
  Header zum neuen Kernel mitkommen. Bei aktivem Secure Boot müssen die VMware-Module signiert sein
  (`mokutil --sb-state`), sonst schlägt Schritt 6 fehl.
- Neustart-Regel *automatisch* wählen, sonst wird der neue Kernel erst beim nächsten Neustart von Hand aktiv
  (dann danach `vmware-modconfig --console --install-all` selbst ausführen).
- VM-Passwort im System unter *Bearbeiten* eintragen. Es wird mit dem `CREDENTIAL_MASTER_KEY` verschlüsselt
  gespeichert, nie angezeigt und nie protokolliert. Auf dem Host kommt es über stdin an, also weder in der von sudo
  protokollierten Kommandozeile noch in der Umgebung; Ansible schreibt außerdem keine Modulaufrufe ins Journal des
  Hosts (`ANSIBLE_NO_TARGET_SYSLOG`). Hinweis: `vmrun` nimmt das Passwort nur als Argument an, es steht
  also für die Dauer des Suspend-Befehls einer verschlüsselten VM in der Prozessliste des Hosts. Wer das vor anderen RDP-Nutzern verbergen will,
  hängt `/proc` mit `hidepid=2` ein.

**Ansible-Konfiguration im Portal ändern:** Unter *Ansible* (nur Owner) lassen sich das Playbook und die Einstellungen der
Patchläufe ansehen und ändern.

- Die Einstellungen (freier Speicher, Zeitlimits, Paketquellen der Distribution) haben Vorrang vor den gleichnamigen Werten
  in der `.env`. Leere Felder folgen weiter der `.env`. Sie gelten ab dem nächsten Lauf, auch für die Automatik.
- Ein geändertes Playbook gilt sofort für von Hand gestartete Läufe. Automatische Läufe nutzen es erst, wenn ein von Hand
  gestarteter Lauf damit erfolgreich war (auch mit Warnungen), bis dahin die letzte erprobte Fassung.
- Vor dem Speichern prüft das Portal YAML, Jinja-Ausdrücke und Ansible-Syntax. Inhaltliche Fehler zeigt erst ein Lauf.
- Schritte dürfen nur auf dem Zielsystem laufen (kein `delegate_to`, `lookup`, `template` usw.), weil im Worker der
  Patch-Schlüssel und der `CREDENTIAL_MASTER_KEY` liegen. Die Prüfung schützt vor Versehen, nicht vor einem böswilligen
  Owner. Die Rolle *Owner* deshalb nur wenigen Personen geben.
- Eigene Fassungen liegen in der Datenbank und überstehen Portal-Updates. Ändert ein Update das ausgelieferte Playbook,
  weist die Seite darauf hin; die Änderungen müssen dann von Hand übernommen werden.
- Keine Passwörter ins Playbook schreiben: Alle Versionen bleiben lesbar gespeichert.

**Proxmox-Snapshots (optional):** Auf dem Proxmox-Host einen eigenen Benutzer mit API-Token und minimalen Rechten anlegen:

```bash
pveum role add PatchPortal -privs "VM.Audit VM.Snapshot"
pveum user add patchportal@pve --comment "Patchportal Snapshots"
pveum acl modify /vms -user patchportal@pve -role PatchPortal
pveum user token add patchportal@pve portal --privsep 0     # Ausgabe: Token-ID und Secret
```

In `.env`: `PROXMOX_URL=https://<proxmox-ip>:8006`, `PROXMOX_TOKEN_ID=patchportal@pve!portal`,
`PROXMOX_TOKEN_SECRET=<secret>`. Bei selbstsigniertem Zertifikat entweder die CA des Hosts
(`/etc/pve/pve-root-ca.pem`) nach `/opt/patchportal/certs/` kopieren und `PROXMOX_CA_FILE=/certs/pve-root-ca.pem`
setzen (der Ordner ist in `portal` und `worker` eingebunden) oder notfalls `PROXMOX_VERIFY_TLS=false`. Bei `PROXMOX_URL` den Namen
oder die IP verwenden, auf die das Zertifikat des Proxmox-Knotens ausgestellt ist. Im System die Proxmox-VMID
eintragen und „Snapshot vor dem Patchen“ anhaken. Snapshots heißen `patchportal-<Lauf>-<Zeit>`.

**Aufbewahrung:** Vom Portal angelegte Snapshots werden nach `SNAPSHOT_KEEP_DAYS` Tagen (Standard 7, `0` = keine
Altersgrenze) gelöscht, auch der letzte einer VM und unabhängig vom Ergebnis des Laufs. Gibt es mehr als
`SNAPSHOT_KEEP_COUNT` (Standard 2) pro VM, fallen die ältesten schon früher weg. Aufgeräumt wird täglich um 06:30 Uhr und
am Ende jedes Patchlaufs. Von Hand angelegte Snapshots zählen nicht mit und werden nie automatisch gelöscht.

**Ansehen und löschen:** Der Menüpunkt *Snapshots* zeigt alle Snapshots der Systeme mit VMID, auch von Hand angelegte.
Owner können sie dort einzeln löschen. Während eines Patchlaufs auf der VM ist das Löschen gesperrt.

**Größe:** Die Proxmox-API liefert keine Snapshot-Größe. Auf dem Proxmox-Host als root, je nach Speicher:

```bash
zfs list -t snapshot -o name,used,creation | grep vm-105     # ZFS: nur von diesem Snapshot belegter Platz
lvs -o lv_name,origin,lv_size,data_percent | grep vm-105      # LVM-Thin: belegter Anteil inkl. gemeinsam genutzter Daten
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
7. Unter *Wartung* Wartungsfenster anlegen (z. B. „Nachts täglich“ 02:00, 120 min und „Dienstag abends“ 18:00, 120 min)
   und bei Bedarf Sperrzeiten. Danach in jedem System unter *Bearbeiten → Patchen und Wartung* Patch-Klasse und Fenster
   setzen. Kritische Systeme brauchen ein Fenster und werden immer nur nach Freigabe gepatcht. Bestehende Systeme stehen
   nach dem Update auf *manuell*.
   Gleichartige Systeme lassen sich unter *Gruppen* zusammenfassen: Die Gruppe legt Patch-Klasse, Fenster, Umfang,
   Neustart, Freigabe und Ankündigung fest, und jede Änderung daran gilt sofort für alle Mitglieder. Soll ein System
   abweichen, dort *Patch-Einstellungen der Gruppe übernehmen* abwählen. Snapshot, VMID und Zusatzschritte bleiben am System.
8. Den ISMS-Nachweis gibt es auf der Systemseite unter *Patch-Historie → CSV-Nachweis* (optional mit Zeitraum) oder für
   alle Systeme unter *Wartung → Patch-Historie aller Systeme*.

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

Beim Update auf die Version mit Patchläufen vorher den Patch-Schlüssel anlegen (Abschnitt 6, `secrets/patch_ed25519`).

Das Portal nicht aktualisieren, solange ein Patchlauf läuft (Dashboard, *Aktuelle Vorgänge*): Der Neustart des Workers
bricht den Lauf mitten in der Ausführung ab.
Fehlt die Datei, legt Docker an ihrer Stelle ein leeres Verzeichnis an. Dann `rm -r secrets/patch_ed25519` und den
Schlüssel neu erzeugen.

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
| Container meldet „Permission denied“ auf `/etc/caddy/Caddyfile` oder `/run/secrets/scan_ssh_key` | SELinux-Kennzeichnung: Dateien müssen unter `/opt/patchportal` liegen und in `docker-compose.yml` mit `:z` eingebunden sein; `ausearch -m avc -ts recent` zeigt die Ablehnung |
| Portal aus einem Netz erreichbar, das firewalld eigentlich sperrt | Erwartet: Docker umgeht firewalld für veröffentlichte Ports. Mit `ALLOWED_NETWORKS` und Proxmox-Firewall einschränken (Abschnitt 3) |
| Browser warnt vor dem Zertifikat | Caddy-Root-Zertifikat verteilen oder Zertifikat der internen PKI nutzen (Abschnitt 6) |
