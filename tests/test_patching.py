from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.config import settings
from app.models import AuditEvent, MaintenanceWindow, PatchHistoryEntry, PatchRun, PendingUpdate, System
from app.patching import proxmox, service
from app.patching.executor import ExecResult, PatchError, pinned_known_hosts
from conftest import login

NOW = datetime(2026, 12, 22, 1, 30, tzinfo=timezone.utc)  # 02:30 Ortszeit, Fenster 02:00-04:00 offen


def _system(db, **kw):
    w = MaintenanceWindow(name="Nachts", weekdays="0,1,2,3,4,5,6", start_time="02:00", duration_minutes=120,
                          active=True)
    db.add(w)
    db.flush()
    s = System(name=kw.pop("name", "srv-a"), address="10.0.0.5", os_family="linux", os_id="debian",
               patch_class="unkritisch", approval_required=False, maintenance_window_id=w.id,
               patch_scope="sicherheit", reboot_policy="auto", ssh_host_key_fingerprint="SHA256:abc", **kw)
    db.add(s)
    db.flush()
    db.add(PendingUpdate(system_id=s.id, package="openssl", installed_version="1", available_version="2",
                         is_security=True, origin="Debian-Security:13/stable-security"))
    db.add(PendingUpdate(system_id=s.id, package="vim", installed_version="1", available_version="2",
                         origin="Debian:13.2/stable"))
    db.commit()
    return s


def test_blockers(db):
    s = _system(db)
    assert service.auto_blocker(s) is None
    s.approval_required = True
    assert "Freigabe" in service.auto_blocker(s)
    s.approval_required, s.patch_class = False, "kritisch"
    assert "Kritische" in service.auto_blocker(s)
    assert service.manual_blocker(s) is None
    s.patch_hooks = "vmware_suspend"
    assert "VMware" in service.manual_blocker(s)
    s.patch_hooks = "nextcloud_app"
    assert service.manual_blocker(s) is None
    s.snapshot_before = True
    assert "Proxmox" in service.manual_blocker(s)
    s.snapshot_before, s.ssh_host_key_fingerprint = False, ""
    assert "Scan" in service.manual_blocker(s)


def test_schedule_auto_once_per_window(db):
    s = _system(db)
    runs = service.schedule_auto(db, NOW)
    assert len(runs) == 1 and runs[0].window_start == datetime(2026, 12, 22, 1, 0, tzinfo=timezone.utc)
    assert service.schedule_auto(db, NOW + timedelta(minutes=5)) == []
    runs[0].status = "ok"
    db.commit()
    assert service.schedule_auto(db, NOW + timedelta(minutes=10)) == []  # gleiches Fenster
    # außerhalb des Fensters bzw. zu kurz vor Ende: nichts
    assert service.schedule_auto(db, NOW + timedelta(hours=5)) == []
    assert service.schedule_auto(db, datetime(2026, 12, 23, 2, 45, tzinfo=timezone.utc)) == []
    # nächste Nacht wieder
    assert len(service.schedule_auto(db, NOW + timedelta(days=1))) == 1


def test_schedule_skips_without_security_updates(db):
    s = _system(db)
    db.query(PendingUpdate).filter_by(package="openssl").delete()
    db.commit()
    assert service.schedule_auto(db, NOW) == []
    s.patch_scope = "alle"
    db.commit()
    assert len(service.schedule_auto(db, NOW)) == 1


def test_announce(db):
    s = _system(db, notify_emails="labor@firma.de", notify_lead_hours=24)
    sent = []
    at = NOW - timedelta(hours=3)  # 23:30 am Vortag
    assert service.announce(db, at, send=lambda subj, html, to: sent.append((subj, to))) == 1
    assert sent[0][1] == ["labor@firma.de"] and "srv-a" in sent[0][0]
    assert service.announce(db, at + timedelta(minutes=5), send=lambda *a: sent.append(a)) == 0


def test_queue_manual_requires_reason_and_no_duplicate(db):
    s = _system(db)
    with pytest.raises(PatchError):
        service.queue_manual(db, s, "anna", " ")
    service.queue_manual(db, s, "anna", "KEV")
    with pytest.raises(PatchError):
        service.queue_manual(db, s, "anna", "nochmal")


def _fake_scan(db, s, started):
    def scan():
        db.add(PatchHistoryEntry(system_id=s.id, ts=datetime.now(timezone.utc), source="apt", transaction_key="apt:x",
                                 action="upgrade", package="openssl", source_package="openssl", old_version="1",
                                 new_version="2", requested_by="patchadm (998)"))
        db.add(PatchHistoryEntry(system_id=s.id, ts=datetime.now(timezone.utc), source="apt", transaction_key="apt:y",
                                 action="upgrade", package="hand", old_version="1", new_version="2",
                                 requested_by="afath (1000)"))
        db.add(PatchHistoryEntry(system_id=s.id, ts=datetime(2026, 1, 1, tzinfo=timezone.utc), source="apt",
                                 transaction_key="apt:alt", action="upgrade", package="alt", old_version="1",
                                 new_version="2"))
        db.commit()
        started.append(True)
    return scan


def test_execute_run_success(db):
    s = _system(db)
    run = service.queue_manual(db, s, "anna", "Test")
    seen, scanned, mails = {}, [], []

    def executor(addr, port, kh, extravars):
        seen.update(extravars, kh=kh)
        return ExecResult(ok=True, log="PLAY RECAP ok=12", stats={
            "pp_changed": True, "pp_reboot_needed": True, "pp_rebooted": True, "pp_new_failed_units": []})

    run = service.execute_run(db, run, executor=executor, host_key_fn=lambda a, p, f: "10.0.0.5 ssh-ed25519 AAA\n",
                              scan_fn=_fake_scan(db, s, scanned), mail_fn=lambda subj, html: mails.append(subj))
    assert run.status == "ok" and run.rebooted and not run.reboot_pending
    assert seen["pp_scope"] == "sicherheit" and seen["pp_security_packages"] == ["openssl"]
    assert run.packages_changed == 1
    assert db.query(PatchHistoryEntry).filter_by(package="openssl").one().via_portal is True
    assert db.query(PatchHistoryEntry).filter_by(package="alt").one().patch_run_id is None
    assert db.query(PatchHistoryEntry).filter_by(package="hand").one().patch_run_id is None
    assert len(run.log_sha256) == 64 and "PLAY RECAP" in run.log
    assert mails and mails[0].startswith("[OK]")
    acts = [e.action for e in db.query(AuditEvent).order_by(AuditEvent.id)]
    assert "patch.start" in acts and acts[-1] == "patch.finish"


def test_execute_run_warnings_and_failures(db):
    s = _system(db)
    s.reboot_policy = "ankuendigen"
    db.commit()
    run = service.queue_manual(db, s, "anna", "Test")
    run = service.execute_run(db, run, executor=lambda *a: ExecResult(ok=True, log="", stats={
        "pp_changed": True, "pp_reboot_needed": True, "pp_rebooted": False, "pp_new_failed_units": ["nginx.service"]}),
        host_key_fn=lambda *a: "x", scan_fn=lambda: None, mail_fn=lambda *a: None)
    assert run.status == "warnung" and run.reboot_pending and "nginx.service" in run.summary

    run = service.queue_manual(db, s, "anna", "Test 2")
    run = service.execute_run(db, run, executor=lambda *a: ExecResult(ok=False, log="fatal", error="Ansible-Status failed"),
                              host_key_fn=lambda *a: "x", scan_fn=lambda: None, mail_fn=lambda *a: None)
    assert run.status == "fehler" and "failed" in run.summary

    run = service.queue_manual(db, s, "anna", "Test 3")
    called = []

    def bad_key(*a):
        raise PatchError("SSH-Hostschlüssel hat sich geändert")
    run = service.execute_run(db, run, executor=lambda *a: called.append(1), host_key_fn=bad_key,
                              scan_fn=lambda: called.append(2), mail_fn=lambda *a: None)
    assert run.status == "fehler" and called == []  # weder Ansible noch Nachscan


def test_missed_window_is_cancelled(db):
    s = _system(db)
    run = service.schedule_auto(db, NOW)[0]
    run.not_after = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()
    run = service.execute_run(db, run, executor=lambda *a: 1 / 0, mail_fn=lambda *a: None)
    assert run.status == "abgebrochen"


class FakePx:
    def __init__(self):
        self.created, self.deleted, self.snaps = [], [], {}

    def create_snapshot(self, vmid, name, desc):
        self.created.append((vmid, name))
        self.snaps[name] = True
        return "pve1"

    def list_snapshots(self, node, vmid):
        return list(self.snaps)

    def delete_snapshot(self, node, vmid, name):
        self.deleted.append(name)

    def close(self):
        pass


def test_snapshot_and_cleanup(db, monkeypatch):
    monkeypatch.setattr(settings, "proxmox_url", "https://pve:8006")
    monkeypatch.setattr(settings, "proxmox_token_id", "root@pam!pp")
    monkeypatch.setattr(settings, "proxmox_token_secret", "x")
    s = _system(db, snapshot_before=True, proxmox_vmid=105)
    px = FakePx()
    run = service.queue_manual(db, s, "anna", "Test")
    run = service.execute_run(db, run, executor=lambda *a: ExecResult(ok=True, log="", stats={}),
                              host_key_fn=lambda *a: "x", proxmox_factory=lambda: px, scan_fn=lambda: None,
                              mail_fn=lambda *a: None)
    assert run.status == "ok" and px.created[0][0] == 105 and run.snapshot_node == "pve1"
    assert proxmox.is_portal_snapshot(run.snapshot_name)
    assert service.cleanup_snapshots(db, datetime.now(timezone.utc), proxmox_factory=lambda: px) == []
    later = datetime.now(timezone.utc) + timedelta(days=settings.snapshot_keep_days + 1)
    assert service.cleanup_snapshots(db, later, proxmox_factory=lambda: px) == [run.snapshot_name]
    assert px.deleted == [run.snapshot_name] and run.snapshot_deleted_at is not None


def test_proxmox_client_with_mock_transport(monkeypatch):
    calls = []

    def handler(req: httpx.Request):
        calls.append((req.method, req.url.path))
        p = req.url.path
        if p.endswith("/cluster/resources"):
            return httpx.Response(200, json={"data": [{"vmid": 105, "node": "pve1", "type": "qemu"}]})
        if p.endswith("/qemu/105/snapshot") and req.method == "POST":
            return httpx.Response(200, json={"data": "UPID:pve1:1"})
        if "/tasks/" in p:
            return httpx.Response(200, json={"data": {"status": "stopped", "exitstatus": "OK"}})
        return httpx.Response(404, json={})
    px = proxmox.Proxmox(httpx.Client(base_url="https://pve/api2/json", transport=httpx.MockTransport(handler)))
    assert px.create_snapshot(105, "patchportal-1-202612220230", "x") == "pve1"
    assert ("POST", "/api2/json/nodes/pve1/qemu/105/snapshot") in calls
    with pytest.raises(proxmox.ProxmoxError):
        px.delete_snapshot("pve1", 105, "manuell-wichtig")


def test_pinned_known_hosts():
    class K:
        def get_fingerprint(self, alg):
            return "SHA256:abc"

        def export_public_key(self, fmt):
            return b"ssh-ed25519 AAAAkey\n"
    assert pinned_known_hosts("10.0.0.5", 22, "SHA256:abc", fetch=lambda a, p: K()) == "10.0.0.5 ssh-ed25519 AAAAkey\n"
    assert pinned_known_hosts("10.0.0.5", 2222, "SHA256:abc", fetch=lambda a, p: K()).startswith("[10.0.0.5]:2222 ")
    with pytest.raises(PatchError):
        pinned_known_hosts("10.0.0.5", 22, "SHA256:xyz", fetch=lambda a, p: K())
    with pytest.raises(PatchError):
        pinned_known_hosts("10.0.0.5", 22, "", fetch=lambda a, p: K())


def test_web_patch_now_and_pages(client, db):
    tok = login(client, "Portal.Owner")
    s = _system(db)
    page = client.get(f"/systems/{s.id}").text
    assert "Jetzt patchen" in page and "Automatik" in page
    r = client.post(f"/systems/{s.id}/patch", data={"csrf_token": tok, "reason": "Test"}, follow_redirects=False)
    assert r.status_code == 400  # ohne Bestätigung
    r = client.post(f"/systems/{s.id}/patch", data={"csrf_token": tok, "reason": "KEV", "confirm": "on"},
                    follow_redirects=False)
    assert r.status_code == 303
    run = db.query(PatchRun).one()
    assert run.status == "wartend" and run.trigger == "manuell"
    assert "wartet auf Ausführung" in client.get(f"/patch-runs/{run.id}").text
    assert "srv-a" in client.get("/patch-runs").text
    r = client.post(f"/patch-runs/{run.id}/cancel", data={"csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    db.refresh(run)
    assert run.status == "abgebrochen"


def test_web_patch_requires_owner(client, db):
    tok = login(client, "Portal.Admin")
    s = _system(db)
    r = client.post(f"/systems/{s.id}/patch", data={"csrf_token": tok, "reason": "x", "confirm": "on"},
                    follow_redirects=False)
    assert r.status_code in (303, 403)
    assert db.query(PatchRun).count() == 0
