import re
from urllib.parse import unquote

from app.guacamole import decrypt_payload
from app.models import AuditEvent, Credential, System
from conftest import login


def _create_system(client, tok, **kw):
    data = {"csrf_token": tok, "name": "srv-web01", "address": "192.168.10.21", "os_family": "linux",
            "protection_need": "normal", "ssh_enabled": "on", "ssh_port": "22", "rdp_port": "3389",
            "scan_enabled": "on"}
    data.update(kw)
    return client.post("/systems/new", data=data, follow_redirects=False)


def test_requires_login(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_owner_flow_system_credential_connect(client, db):
    tok = login(client, "Portal.Owner")
    r = _create_system(client, tok)
    assert r.status_code == 303
    s = db.query(System).one()
    assert s.name == "srv-web01"

    r = client.post(f"/systems/{s.id}/credentials", data={
        "csrf_token": tok, "protocol": "ssh", "username": "anna", "password": "Sehr-Geheim-1"}, follow_redirects=False)
    assert r.status_code == 303
    cred = db.query(Credential).one()
    assert b"Sehr-Geheim-1" not in cred.ciphertext

    page = client.get(f"/systems/{s.id}").text
    assert "Sehr-Geheim-1" not in page
    assert "SSH verbinden" in page

    r = client.post(f"/systems/{s.id}/connect/ssh", data={"csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    loc = r.headers["location"]
    assert loc.startswith("/guacamole/#/?data=")
    payload = decrypt_payload(unquote(loc.split("data=", 1)[1]), bytes.fromhex("4c0b569e4c96df157eee1b65dd0e4d41"))
    conn = next(iter(payload["connections"].values()))
    assert conn["protocol"] == "ssh"
    assert conn["parameters"]["hostname"] == "192.168.10.21"
    assert conn["parameters"]["password"] == "Sehr-Geheim-1"
    assert payload["singleUse"] is True

    actions = [e.action for e in db.query(AuditEvent).order_by(AuditEvent.id)]
    for a in ["auth.login", "system.create", "credential.save", "credential.decrypt", "session.start"]:
        assert a in actions
    assert "Sehr-Geheim-1" not in "".join(e.details for e in db.query(AuditEvent))

    # Seiten rendern
    for url in ["/", "/systems", "/findings", "/audit", "/scans", f"/systems/{s.id}/edit"]:
        assert client.get(url).status_code == 200, url
    r = client.get("/audit/export.csv")
    assert r.status_code == 200 and "credential.decrypt" in r.text


def test_other_user_cannot_use_credentials(client, db):
    tok = login(client, "Portal.Owner", "Anna")
    _create_system(client, tok)
    s = db.query(System).one()
    client.post(f"/systems/{s.id}/credentials", data={"csrf_token": tok, "protocol": "ssh", "username": "anna",
                                                       "password": "x"})
    client.cookies.clear()
    tok2 = login(client, "Portal.Admin", "Bernd")
    r = client.post(f"/systems/{s.id}/connect/ssh", data={"csrf_token": tok2}, follow_redirects=False)
    assert r.status_code == 400  # Bernd hat keine eigenen Zugangsdaten


def test_reader_cannot_create_or_connect(client, db):
    tok = login(client, "Portal.Reader")
    r = _create_system(client, tok)
    assert r.status_code == 403
    assert client.get("/systems/new").status_code == 403


def test_csrf_required(client):
    login(client, "Portal.Owner")
    r = _create_system(client, "falsch")
    assert r.status_code == 400


def test_security_headers(client):
    r = client.get("/login")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_queue_scan_and_note(client, db):
    tok = login(client, "Portal.Admin")
    s = System(name="srv-db01", address="10.0.0.5")
    db.add(s)
    db.commit()
    assert client.post(f"/systems/{s.id}/scan", data={"csrf_token": tok}, follow_redirects=False).status_code == 303
    assert client.post(f"/systems/{s.id}/note", data={"csrf_token": tok, "text": "KB manuell"},
                       follow_redirects=False).status_code == 303
    page = client.get(f"/systems/{s.id}").text
    assert "KB manuell" in page and "scan_system" in page
