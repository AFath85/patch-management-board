import json
import time

import httpx
import pytest

from app.config import settings
from app.models import AuditEvent, Job, PatchRun, System
from app.patching import proxmox, snapshots
from app.patching.executor import PatchError
from conftest import login

OLD, MID, NEW = "patchportal-1-202612010300", "patchportal-2-202612080300", "patchportal-3-202612150300"


class Pve:
    """Kleiner Ersatz für die Proxmox-API (HTTP-Ebene)."""

    def __init__(self):
        # absichtlich unsortiert, wie es die API liefern kann
        now, day = int(time.time()), 86400
        self.snaps = {105: [(NEW, now - day), ("vor-umbau", now - 90 * day), (OLD, now - 3 * day), (MID, now - 2 * day)],
                      106: []}
        self.deleted, self.exit = [], "OK"

    def __call__(self, req):
        p = req.url.path.removeprefix("/api2/json")
        if p == "/cluster/resources":
            return httpx.Response(200, json={"data": [
                {"vmid": 105, "node": "pve1", "type": "qemu", "name": "nextcloud"},
                {"vmid": 106, "node": "pve1", "type": "qemu", "name": "leer"}, {"vmid": 200, "type": "lxc", "node": "pve1"}]})
        if "/tasks/" in p:
            return httpx.Response(200, json={"data": {"status": "stopped", "exitstatus": self.exit}})
        vmid = int(p.split("/")[4])
        if req.method == "DELETE":
            name = p.split("/")[-1]
            self.deleted.append((vmid, name))
            if self.exit == "OK":
                self.snaps[vmid] = [s for s in self.snaps[vmid] if s[0] != name]
            return httpx.Response(200, json={"data": "UPID:1"})
        return httpx.Response(200, json={"data": [{"name": n, "snaptime": t, "description": "x"} for n, t in self.snaps[vmid]]
                                         + [{"name": "current", "digest": "x"}]})


@pytest.fixture()
def pve(monkeypatch):
    fake = Pve()
    for k, v in (("proxmox_url", "https://pve:8006"), ("proxmox_token_id", "a@pve!b"), ("proxmox_token_secret", "x")):
        monkeypatch.setattr(settings, k, v)
    real = httpx.Client
    monkeypatch.setattr(proxmox.httpx, "Client", lambda **kw: real(
        base_url=kw["base_url"], transport=httpx.MockTransport(fake)))
    return fake


def _sys(db, name="cloud", vmid=105):
    s = System(name=name, address="10.0.0.9", proxmox_vmid=vmid)
    db.add(s)
    db.commit()
    return s


def test_cleanup_keeps_two_newest_and_manual(db, pve):
    s = _sys(db)
    run = PatchRun(system_id=s.id, trigger="manuell", status="fehler", snapshot_name=OLD, snapshot_vmid=105,
                   snapshot_node="pve-alt")
    gone = PatchRun(system_id=s.id, trigger="manuell", status="ok", snapshot_name="patchportal-9-202611010300",
                    snapshot_vmid=105)
    db.add_all([run, gone])
    db.commit()
    assert snapshots.cleanup(db) == [OLD]
    assert {n for n, _ in pve.snaps[105]} == {"vor-umbau", MID, NEW}
    assert run.snapshot_deleted_at and gone.snapshot_deleted_at
    assert snapshots.cleanup(db) == []


@pytest.mark.parametrize("days,left", [(7, set()), (0, {MID, NEW})])
def test_cleanup_by_age_removes_even_the_last(db, pve, monkeypatch, days, left):
    monkeypatch.setattr(settings, "snapshot_keep_days", days)
    s = _sys(db)
    db.add(PatchRun(system_id=s.id, trigger="manuell", status="warnung", snapshot_name=NEW, snapshot_vmid=105))
    db.commit()
    pve.snaps[105] = [(n, t - 10 * 86400) for n, t in pve.snaps[105]]
    snapshots.cleanup(db)
    assert {n for n, _ in pve.snaps[105]} == left | {"vor-umbau"}


def test_cleanup_age_applies_below_count(db, pve):
    _sys(db)
    now = int(time.time())
    pve.snaps[105] = [(OLD, now - 7 * 86400 - 60), (NEW, now - 7 * 86400 + 600)]
    assert snapshots.cleanup(db) == [OLD]
    assert "älter als 7 Tage" in db.query(AuditEvent).filter_by(action="snapshot.delete").one().details


def test_cleanup_skips_vm_with_running_patch(db, pve):
    s = _sys(db)
    db.add(PatchRun(system_id=s.id, trigger="manuell", status="laeuft"))
    db.commit()
    assert snapshots.cleanup(db) == [] and pve.deleted == []
    with pytest.raises(PatchError):
        snapshots.queue_delete(db, s, OLD, "anna")


def test_page_and_delete_via_worker(client, db, pve):
    from app import worker
    tok = login(client)
    s = _sys(db)
    _sys(db, "leer", 106)
    _sys(db, "falsch", 999)
    page = client.get("/snapshots").text
    assert page.index(NEW) < page.index(MID) < page.index(OLD) < page.index("vor-umbau")
    assert "nextcloud" in page and "Keine Snapshots" in page and "VMID 999 nicht gefunden" in page
    assert "leer" not in client.get(f"/snapshots?system={s.id}").text
    assert f"/snapshots?system={s.id}" in client.get(f"/systems/{s.id}").text

    url = f"/systems/{s.id}/snapshots/delete"
    assert client.post(url, data={"csrf_token": tok, "name": "vor-umbau"}).status_code == 400  # ohne Bestätigung
    for bad in ("current", "../../105/status/stop", ""):
        assert client.post(url, data={"csrf_token": tok, "name": bad, "confirm": "on"}).status_code in (400, 422)
    data = {"csrf_token": tok, "name": "vor-umbau", "confirm": "on"}
    assert client.post(url, data=data, follow_redirects=False).status_code == 303
    assert client.post(url, data=data).status_code == 400  # schon eingereiht
    assert "wird gelöscht" in client.get("/snapshots").text
    s.proxmox_vmid = 106  # spätere Änderung darf den Auftrag nicht umlenken
    db.commit()
    state = client.get("/live/snapshots").headers["X-Live-State"]
    worker.process_jobs()
    db.expire_all()
    assert pve.deleted == [(105, "vor-umbau")]
    assert db.query(Job).one().status == "fertig"
    assert client.get("/live/snapshots").headers["X-Live-State"] != state
    ev = db.query(AuditEvent).filter_by(action="snapshot.delete").one()
    assert ev.actor == "anna@dev.local" and json.loads(ev.details)["vmid"] == 105


def test_failed_delete_is_shown(client, db, pve):
    from app import worker
    login(client)
    s = _sys(db)
    pve.exit = "VM is locked (backup)"
    snapshots.queue_delete(db, s, MID, "anna")
    worker.process_jobs()
    db.expire_all()
    page = client.get("/snapshots").text
    assert "Löschen fehlgeschlagen" in page and "VM is locked" in page
    assert db.query(AuditEvent).filter_by(action="snapshot.delete").count() == 0


def test_delete_requires_owner_and_page_survives_outage(client, db, monkeypatch, pve):
    tok = login(client, "Portal.Admin")
    s = _sys(db)
    assert "Snapshot löschen" not in client.get("/snapshots").text
    client.post(f"/systems/{s.id}/snapshots/delete", data={"csrf_token": tok, "name": OLD, "confirm": "on"})
    assert db.query(Job).count() == 0

    def down(**kw):
        def fail(req):
            raise httpx.ConnectError("No route to host")
        return _client(fail)
    monkeypatch.setattr(proxmox.httpx, "Client", down)
    r = client.get("/snapshots")
    assert r.status_code == 200 and "Proxmox nicht erreichbar" in r.text


_Real = httpx.Client


def _client(handler):
    return _Real(base_url="https://pve/api2/json", transport=httpx.MockTransport(handler))
