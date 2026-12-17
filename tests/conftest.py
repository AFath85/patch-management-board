import base64
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.update({
    "DATABASE_URL": "sqlite:///" + str(ROOT / "tests" / ".test.db"),
    "SECRET_KEY": "test-secret-key-0123456789-0123456789",
    "AUTH_MODE": "dev",
    "COOKIE_SECURE": "false",
    "CREDENTIAL_MASTER_KEY": base64.b64encode(b"k" * 32).decode(),
    "GUAC_JSON_SECRET_KEY": "4c0b569e4c96df157eee1b65dd0e4d41",
    "MAIL_MODE": "none",
    "TZ": "Europe/Berlin",
})


@pytest.fixture()
def db():
    from app.db import Base, SessionLocal, get_engine, reset_engine
    reset_engine()
    db_file = ROOT / "tests" / ".test.db"
    if db_file.exists():
        db_file.unlink()
    Base.metadata.create_all(get_engine())
    s = SessionLocal()
    yield s
    s.close()
    reset_engine()
    if db_file.exists():
        db_file.unlink()


@pytest.fixture()
def client(db):
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app, base_url="http://testserver") as c:
        yield c


def csrf_of(client):
    import re
    r = client.get("/login")
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    return m.group(1)


def login(client, role="Portal.Owner", name="Anna"):
    tok = csrf_of(client)
    r = client.post("/login/dev", data={"name": name, "role": role, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303
    # Nach der Anmeldung wird die Sitzung erneuert, daher neues Formular-Token holen
    import re
    page = client.get("/systems").text
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
