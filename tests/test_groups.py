from app.models import AuditEvent, MaintenanceWindow, PatchRun, System, SystemGroup
from app.patching import service
from conftest import login
from test_patching import NOW, _system


def _group(client, tok, url="/groups/new", **kw):
    data = {"csrf_token": tok, "name": "Webserver", "patch_class": "unkritisch", "patch_scope": "alle",
            "reboot_policy": "auto", "notify_lead_hours": "24"}
    data.update(kw)
    return client.post(url, data=data, follow_redirects=False)


def _form(tok, **kw):
    data = {"csrf_token": tok, "name": "web02", "address": "10.0.0.6", "os_family": "linux", "ssh_port": "22",
            "protection_need": "normal", "patch_class": "manuell", "patch_scope": "sicherheit",
            "reboot_policy": "nie"}
    data.update(kw)
    return data


def _member(db, name, group=None, **kw):
    s = System(name=name, address="10.0.0.9", os_family="linux", ssh_host_key_fingerprint="SHA256:x",
               group_id=group.id if group else None, group_policy=group is not None, **kw)
    db.add(s)
    db.commit()
    return s


def test_group_passes_settings_to_members(client, db):
    tok = login(client)
    a = _system(db, name="web01")
    w = db.query(MaintenanceWindow).one()
    assert _group(client, tok, system_ids=[str(a.id)], maintenance_window_id=str(w.id)).status_code == 303
    g = db.query(SystemGroup).one()
    db.refresh(a)
    assert (a.group_id, a.group_policy, a.patch_scope) == (g.id, True, "alle")

    # System direkt beim Anlegen zuordnen: Gruppe gewinnt gegen die mitgeschickten Einzelwerte
    client.post("/systems/new", data=_form(tok, group_id=str(g.id), group_policy="on"))
    b = db.query(System).filter_by(name="web02").one()
    assert (b.patch_class, b.patch_scope, b.reboot_policy, b.maintenance_window_id) == (
        "unkritisch", "alle", "auto", w.id)
    # Mitglied mit eigenen Einstellungen
    client.post("/systems/new", data=_form(tok, name="web03", group_id=str(g.id)))
    c = db.query(System).filter_by(name="web03").one()
    assert (c.group_id, c.group_policy, c.reboot_policy) == (g.id, False, "nie")

    # Änderung an der Gruppe wirkt auf a und b, nicht auf c
    ids = [str(x.id) for x in (a, b, c)]
    _group(client, tok, f"/groups/{g.id}/edit", system_ids=ids, patch_scope="sicherheit",
           reboot_policy="ankuendigen", maintenance_window_id=str(w.id))
    db.expire_all()
    assert [x.reboot_policy for x in (a, b, c)] == ["ankuendigen", "ankuendigen", "nie"]
    upd = [e for e in db.query(AuditEvent).filter_by(action="system.update")]
    assert {e.system_name for e in upd} == {"web01", "web02"}

    for url in ["/groups", f"/groups/{g.id}", f"/groups/{g.id}/edit", "/groups/new", f"/systems/{a.id}",
                f"/systems/{a.id}/edit", f"/systems/new?group={g.id}"]:
        page = client.get(url)
        assert page.status_code == 200, url
    assert "Webserver" in client.get("/systems").text

    # Entfernen und Löschen: Einstellungen bleiben am System stehen
    _group(client, tok, f"/groups/{g.id}/edit", system_ids=ids[1:], patch_scope="alle",
           maintenance_window_id=str(w.id))
    db.expire_all()
    assert (a.group_id, a.group_policy, a.patch_scope) == (None, False, "sicherheit")
    client.post(f"/groups/{g.id}/delete", data={"csrf_token": tok})
    db.expire_all()
    assert db.query(SystemGroup).count() == 0
    assert (b.group_id, b.group_policy, b.patch_scope) == (None, False, "alle")


def test_group_validation(client, db):
    tok = login(client)
    assert _group(client, tok, patch_class="kritisch").status_code == 400  # ohne Fenster
    assert _group(client, tok).status_code == 303
    assert _group(client, tok).status_code == 400  # Name doppelt
    r = client.post("/systems/new", data=_form(tok, group_id="999", group_policy="on"), follow_redirects=False)
    assert r.status_code == 400
    # Fenster einer kritischen Gruppe ist geschützt, auch ohne Mitglieder
    w = MaintenanceWindow(name="Di", weekdays="1")
    db.add(w)
    db.commit()
    _group(client, tok, name="DB", patch_class="kritisch", maintenance_window_id=str(w.id))
    g = db.query(SystemGroup).filter_by(name="DB").one()
    assert g.approval_required is True
    r = client.post(f"/maintenance/windows/{w.id}/delete", data={"csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 400


def test_patch_group_now(client, db):
    tok = login(client)
    _group(client, tok)
    g = db.query(SystemGroup).one()
    a, b = _member(db, "web01", g), _member(db, "web02", g)
    blocked = _member(db, "hv01", g, patch_hooks="vmware_suspend")
    blocked.ssh_host_key_fingerprint = ""
    db.commit()
    other = _member(db, "fremd")
    url = f"/groups/{g.id}/patch"
    assert client.post(url, data={"csrf_token": tok, "reason": "x"}, follow_redirects=False).status_code == 400
    assert client.post(url, data={"csrf_token": tok, "confirm": "on"}, follow_redirects=False).status_code == 400
    r = client.post(url, data={"csrf_token": tok, "reason": "Monatspatch", "confirm": "on"}, follow_redirects=False)
    assert r.status_code == 303
    runs = db.query(PatchRun).all()
    assert {x.system_id for x in runs} == {a.id, b.id} and other.id not in {x.system_id for x in runs}
    assert all(x.group_id == g.id and x.reason == "Monatspatch" for x in runs)
    page = client.get(f"/groups/{g.id}").text
    assert "Übersprungen: hv01" in page
    # alle Läufe schon aktiv: kein zweiter Satz
    r = client.post(url, data={"csrf_token": tok, "reason": "x", "confirm": "on"}, follow_redirects=False)
    assert r.status_code == 400 and db.query(PatchRun).count() == 2
    assert client.get("/patch-runs").status_code == 200 and client.get(f"/patch-runs/{runs[0].id}").status_code == 200
    # Löschen der Gruppe lässt die Läufe als Nachweis stehen
    client.post(f"/groups/{g.id}/delete", data={"csrf_token": tok})
    db.expire_all()
    assert db.query(PatchRun).count() == 2 and runs[0].group_id is None


def test_only_owner_manages_groups(client, db):
    tok = login(client, "Portal.Admin")
    g = SystemGroup(name="Webserver")
    db.add(g)
    db.commit()
    assert _group(client, tok, name="neu").status_code == 403
    r = client.post(f"/groups/{g.id}/patch", data={"csrf_token": tok, "reason": "x", "confirm": "on"},
                    follow_redirects=False)
    assert r.status_code == 403
    assert client.get(f"/groups/{g.id}").status_code == 200


def test_automatic_run_records_group(db):
    s = _system(db)
    g = SystemGroup(name="Webserver")
    db.add(g)
    db.flush()
    s.group_id = g.id
    db.commit()
    assert service.schedule_auto(db, NOW)[0].group_id == g.id
