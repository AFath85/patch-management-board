from datetime import date, datetime, timezone
from zoneinfo import ZoneInfo

from app.maintenance import describe, next_window, occurrences
from app.models import AuditEvent, ChangeFreeze, Finding, MaintenanceWindow, PatchHistoryEntry, System, Vulnerability
from app.scanner import runner
from app.scanner.history import diff_rpm, fixed_cves, parse_apt_history, parse_rpm_list, store_history
from app.scanner.linux import ScanResult
from conftest import login

TZ = ZoneInfo("Europe/Berlin")

APT_HISTORY = """
Start-Date: 2026-12-01  10:15:02
Commandline: apt-get -y upgrade
Requested-By: afath (1000)
Upgrade: openssh-client:amd64 (1:9.2p1-2+deb12u2, 1:9.2p1-2+deb12u3), openssh-server:amd64 (1:9.2p1-2+deb12u2, 1:9.2p1-2+deb12u3)
Install: linux-image-6.1.0-22-amd64:amd64 (6.1.94-1, automatic)
End-Date: 2026-12-01  10:16:40

Start-Date: 2026-12-02  06:25:11
Commandline: /usr/bin/unattended-upgrade
Remove: oldlib:amd64 (1.0-1)
End-Date: 2026-12-02  06:25:12
"""


def test_parse_apt_history():
    ch = parse_apt_history(APT_HISTORY, TZ)
    assert [(c.action, c.package) for c in ch] == [
        ("upgrade", "openssh-client"), ("upgrade", "openssh-server"), ("install", "linux-image-6.1.0-22-amd64"),
        ("remove", "oldlib")]
    assert ch[0].old_version == "1:9.2p1-2+deb12u2" and ch[0].new_version == "1:9.2p1-2+deb12u3"
    assert ch[0].requested_by == "afath (1000)" and ch[0].command == "apt-get -y upgrade"
    assert ch[0].ts == datetime(2026, 12, 1, 9, 15, 2, tzinfo=timezone.utc)  # MEZ -> UTC
    assert ch[2].new_version == "6.1.94-1" and ch[2].old_version == ""
    assert ch[3].requested_by == "unattended-upgrades" and ch[3].old_version == "1.0-1"


def test_rpm_diff():
    old = {"openssl": ["1:3.0.7-24.el9"], "kernel": ["5.14.0-427.el9"], "gone": ["1.0-1"]}
    pkgs = parse_rpm_list("openssl\t1:3.0.7-27.el9\t1765000000\nkernel\t0:5.14.0-427.el9\t1700000000\n"
                          "kernel\t0:5.14.0-503.el9\t1765000100\nnewpkg\t(none):2.0-1\t1765000200\n")
    scan = datetime(2026, 12, 18, tzinfo=timezone.utc)
    ch = {(c.package, c.action): c for c in diff_rpm(old, pkgs, scan)}
    assert ch[("openssl", "upgrade")].old_version == "1:3.0.7-24.el9"
    assert ch[("openssl", "upgrade")].ts == datetime.fromtimestamp(1765000000, timezone.utc)
    assert ch[("kernel", "install")].new_version == "5.14.0-503.el9"
    assert ch[("newpkg", "install")].new_version == "2.0-1"
    assert ch[("gone", "remove")].ts == scan
    assert len(ch) == 4


def test_maintenance_next_window_and_freeze():
    w = MaintenanceWindow(name="Di abends", weekdays="1", start_time="18:00", duration_minutes=120, active=True)
    after = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)  # Donnerstag
    st, en = next_window(w, after, TZ)
    assert st == datetime(2026, 12, 22, 17, 0, tzinfo=timezone.utc) and (en - st).seconds == 7200
    # Sperrzeit über Weihnachten -> nächster Termin erst im Januar
    fr = [ChangeFreeze(name="Weihnachten", start_date=date(2026, 12, 21), end_date=date(2027, 1, 3))]
    st, _ = next_window(w, after, TZ, fr)
    assert st.date() == date(2027, 1, 5)
    # Laufendes Fenster zählt mit, auch über Mitternacht
    n = MaintenanceWindow(name="Nachts", weekdays="0,1,2,3,4,5,6", start_time="23:00", duration_minutes=180, active=True)
    st, _ = next_window(n, datetime(2026, 12, 18, 0, 30, tzinfo=timezone.utc), TZ)  # 01:30 Ortszeit
    assert st == datetime(2026, 12, 17, 22, 0, tzinfo=timezone.utc)
    assert len(occurrences(n, after, TZ, limit=3)) == 3
    assert describe(n) == "täglich 23:00 Uhr, 3 h"
    n.active = False
    assert next_window(n, after, TZ) is None


def test_history_import_via_scan_and_cve_link(db, monkeypatch):
    s = System(name="srv-web01", address="10.0.0.1", os_family="linux", scan_enabled=True)
    db.add(s)
    db.add(Vulnerability(cve_id="CVE-2024-6387"))
    db.commit()
    db.add(Finding(system_id=s.id, cve_id="CVE-2024-6387", package="openssh", installed_version="1:9.2p1-2+deb12u2",
                   fixed_version="1:9.2p1-2+deb12u3", resolved_at=datetime.now(timezone.utc)))
    db.commit()

    res = ScanResult(os_id="debian", os_version="12", family="debian", host_key_fingerprint="SHA256:x",
                     apt_history=APT_HISTORY,
                     installed={"openssh-client": ("openssh", "1:9.2p1-2+deb12u3"),
                                "openssh-server": ("openssh", "1:9.2p1-2+deb12u3")})
    monkeypatch.setattr(runner, "enrich_vulnerabilities", lambda *a: None)
    seen = {}

    def fake_scan(targets):
        seen.update({t["id"]: t["full_history"] for t in targets})
        return {t["id"]: res for t in targets}

    runner.run_scan(db, scan_fn=fake_scan)
    assert seen[s.id] is True
    assert db.query(PatchHistoryEntry).count() == 4
    # zweiter Scan: nichts doppelt, nur noch aktuelle Datei
    runner.run_scan(db, scan_fn=fake_scan)
    assert seen[s.id] is False
    assert db.query(PatchHistoryEntry).count() == 4

    e = db.query(PatchHistoryEntry).filter_by(package="openssh-server").one()
    assert e.source_package == "openssh"
    resolved = db.query(Finding).all()
    assert fixed_cves(e, resolved) == ["CVE-2024-6387"]
    k = db.query(PatchHistoryEntry).filter_by(package="linux-image-6.1.0-22-amd64").one()
    assert fixed_cves(k, resolved) == []


def test_store_history_dedup(db):
    s = System(name="a", address="1.1.1.1")
    db.add(s)
    db.commit()
    ch = parse_apt_history(APT_HISTORY, TZ)
    assert store_history(db, s, ch) == 4
    assert store_history(db, s, ch + ch) == 0


def _system_form(tok, **kw):
    data = {"csrf_token": tok, "name": "nws-ir-hv-03", "address": "192.168.10.30", "os_family": "linux",
            "protection_need": "hoch", "ssh_enabled": "on", "ssh_port": "22", "rdp_port": "3389",
            "scan_enabled": "on", "patch_class": "unkritisch", "patch_scope": "sicherheit",
            "reboot_policy": "auto", "notify_lead_hours": "24"}
    data.update(kw)
    return data


def test_web_maintenance_and_patch_fields(client, db):
    tok = login(client, "Portal.Owner")
    r = client.post("/maintenance/windows", data={"csrf_token": tok, "name": "Dienstag abends", "start_time": "18:00",
                                                  "duration_minutes": "120", "weekdays": ["1"], "active": "on"},
                    follow_redirects=False)
    assert r.status_code == 303
    w = db.query(MaintenanceWindow).one()
    assert w.weekdays == "1" and w.start_time == "18:00"

    # kritisch ohne Fenster wird abgelehnt
    r = client.post("/systems/new", data=_system_form(tok, patch_class="kritisch"), follow_redirects=False)
    assert r.status_code == 400
    # Snapshot ohne VMID wird abgelehnt
    r = client.post("/systems/new", data=_system_form(tok, snapshot_before="on"), follow_redirects=False)
    assert r.status_code == 400

    r = client.post("/systems/new", data=_system_form(
        tok, patch_class="kritisch", maintenance_window_id=str(w.id), snapshot_before="on", proxmox_vmid="105",
        patch_hooks=["vmware_suspend", "unbekannt"], notify_emails="labor@firma.de; it@firma.de",
        vm_password="vm-geheim"),
        follow_redirects=False)
    assert r.status_code == 303
    s = db.query(System).one()
    db.refresh(s)
    assert s.patch_class == "kritisch" and s.approval_required is True  # bei kritisch erzwungen
    assert s.patch_hooks == "vmware_suspend" and s.notify_emails == "labor@firma.de, it@firma.de"
    assert s.proxmox_vmid == 105 and s.maintenance_window_id == w.id
    from app.patching.secrets import unseal_vm_password
    assert "vm-geheim" not in s.vm_password_sealed and unseal_vm_password(s.id, s.vm_password_sealed) == "vm-geheim"
    assert "vm-geheim" not in " ".join(str(e.details) for e in db.query(AuditEvent))
    sealed = s.vm_password_sealed
    # Bearbeiten ohne Passwort behält es, Löschen entfernt es
    form = _system_form(tok, patch_class="kritisch", maintenance_window_id=str(w.id), snapshot_before="on",
                        proxmox_vmid="105", patch_hooks=["vmware_suspend"])
    assert client.post(f"/systems/{s.id}/edit", data=form, follow_redirects=False).status_code == 303
    db.refresh(s)
    assert s.vm_password_sealed == sealed
    assert "VM-Passwort: hinterlegt" in client.get(f"/systems/{s.id}").text
    form["vm_password_clear"] = "on"
    assert client.post(f"/systems/{s.id}/edit", data=form, follow_redirects=False).status_code == 303
    db.refresh(s)
    assert s.vm_password_sealed == ""

    page = client.get(f"/systems/{s.id}").text
    assert "Patch-Historie" in page and "Dienstag abends" in page and "VMware-Workstation" in page
    assert "Dienstag abends" in client.get("/maintenance").text
    assert "kritisch" in client.get("/systems").text

    # Fenster mit kritischem System kann nicht gelöscht werden
    r = client.post(f"/maintenance/windows/{w.id}/delete", data={"csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 400

    r = client.post("/maintenance/freezes", data={"csrf_token": tok, "name": "Jahresabschluss",
                                                  "start_date": "2026-12-28", "end_date": "2027-01-02"},
                    follow_redirects=False)
    assert r.status_code == 303 and db.query(ChangeFreeze).count() == 1

    db.add(PatchHistoryEntry(system_id=s.id, ts=datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc), source="apt",
                             transaction_key="apt:x", action="upgrade", package="openssl", source_package="openssl",
                             old_version="3.0.11-1~deb12u1", new_version="3.0.11-1~deb12u2", requested_by="afath"))
    db.commit()
    csv_text = client.get(f"/systems/{s.id}/patch-history.csv").text
    assert "openssl" in csv_text and "3.0.11-1~deb12u2" in csv_text and "Aktualisiert" in csv_text
    assert "openssl" not in client.get(f"/systems/{s.id}/patch-history.csv?von=2026-12-02").text
    assert "openssl" in client.get("/patch-history.csv?von=2026-11-01&bis=2026-12-01").text

    actions = {e.action for e in db.query(AuditEvent)}
    assert {"maintenance.create", "system.create", "freeze.create"} <= actions


def test_reader_cannot_change_maintenance(client, db):
    tok = login(client, "Portal.Reader")
    r = client.post("/maintenance/windows", data={"csrf_token": tok, "name": "x", "start_time": "02:00",
                                                  "duration_minutes": "60", "weekdays": ["0"]}, follow_redirects=False)
    assert r.status_code in (303, 403)
    assert db.query(MaintenanceWindow).count() == 0


def test_third_party_updates_flagged(client, db):
    from app.models import PendingUpdate, is_third_party_origin
    assert is_third_party_origin("trixie", "debian")
    assert not is_third_party_origin("Debian-Security:13/stable-security", "debian")
    assert not is_third_party_origin("Ubuntu:24.04/noble-updates", "ubuntu")
    assert not is_third_party_origin("epel", "almalinux")
    tok = login(client, "Portal.Owner")
    s = System(name="nextcloud", address="10.0.0.9", os_family="linux", os_id="debian", patch_scope="sicherheit")
    db.add(s)
    db.commit()
    db.add_all([PendingUpdate(system_id=s.id, package="php8.3-cli", installed_version="8.3.37-5", available_version="8.3.38-1",
                              origin="trixie"),
                PendingUpdate(system_id=s.id, package="openssl", installed_version="3.5.1-1", available_version="3.5.1-2",
                              origin="Debian:13.2/stable")])
    db.commit()
    page = client.get(f"/systems/{s.id}").text
    assert "1 Update aus Fremdquellen" in page and "nicht bewertbar" in page and "nur Sicherheitsupdates" in page
    assert "Fremdquellen ohne CVE-Bewertung" in client.get("/").text


def test_host_timezone_for_apt_history():
    from app.scanner.history import host_tzinfo
    from app.scanner.linux import parse_host_tz
    assert parse_host_tz("/usr/share/zoneinfo/Europe/Berlin\n+0100\n") == "Europe/Berlin"
    assert parse_host_tz("/etc/localtime\n+0000\n") == "+0000"
    assert parse_host_tz("/usr/share/zoneinfo/Etc/UTC\n+0000\n") == "Etc/UTC"
    utc = host_tzinfo("+0000", TZ)
    ch = parse_apt_history(APT_HISTORY, utc)
    assert ch[0].ts == datetime(2026, 12, 1, 10, 15, 2, tzinfo=timezone.utc)
    assert host_tzinfo("Quatsch/Zone", TZ) is TZ and host_tzinfo("", TZ) is TZ
