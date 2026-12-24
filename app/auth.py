"""Anmeldung über Microsoft Entra ID (OpenID Connect, Authorization Code Flow mit PKCE) und Rollen.

App-Rollen (in der App-Registrierung anzulegen, Wert in Klammern):
  Leser (Portal.Reader)  - Dashboard, Findings, Audit-Log lesen
  Admin (Portal.Admin)   - zusätzlich eigene Zugangsdaten, Verbinden, Scan anstoßen, Vermerke
  Owner (Portal.Owner)   - zusätzlich Systeme anlegen/ändern/löschen, Einstellungen
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass

from fastapi import HTTPException, Request

from .config import settings

ROLE_READER, ROLE_ADMIN, ROLE_OWNER = "Portal.Reader", "Portal.Admin", "Portal.Owner"
ROLE_LEVEL = {ROLE_READER: 1, ROLE_ADMIN: 2, ROLE_OWNER: 3}
ROLE_LABEL = {ROLE_READER: "Leser", ROLE_ADMIN: "Admin", ROLE_OWNER: "Owner"}


@dataclass
class CurrentUser:
    id: int
    oid: str
    name: str
    upn: str
    roles: list[str]

    @property
    def level(self) -> int:
        return max((ROLE_LEVEL.get(r, 0) for r in self.roles), default=0)

    @property
    def role_label(self) -> str:
        top = max(self.roles, key=lambda r: ROLE_LEVEL.get(r, 0), default="")
        return ROLE_LABEL.get(top, "keine")

    @property
    def is_admin(self) -> bool:
        return self.level >= 2

    @property
    def is_owner(self) -> bool:
        return self.level >= 3


class LoginRequired(Exception):
    pass


def msal_app():
    import msal
    return msal.ConfidentialClientApplication(
        settings.entra_client_id, authority=settings.entra_authority,
        client_credential=settings.entra_client_secret,
    )


def client_ip(request: Request) -> str:
    # Caddy setzt X-Forwarded-For; uvicorn wird mit --proxy-headers gestartet
    return request.client.host if request.client else ""


def current_user(request: Request) -> CurrentUser:
    sess = request.session
    uid = sess.get("uid")
    if not uid:
        raise LoginRequired()
    now = int(time.time())
    if now - sess.get("login_at", 0) > settings.session_max_hours * 3600 or \
            now - sess.get("seen_at", 0) > settings.session_idle_minutes * 60:
        sess.clear()
        raise LoginRequired()
    sess["seen_at"] = now
    return CurrentUser(id=uid, oid=sess["oid"], name=sess.get("name", ""), upn=sess.get("upn", ""),
                       roles=sess.get("roles", []))


def require_reader_passive(request: Request) -> CurrentUser:
    """Für die automatische Live-Anzeige: liest die Sitzung nur und verlängert die Leerlaufzeit nicht.

    Die Anzeige läuft auch nach Ablauf der Leerlaufzeit weiter (höchstens bis session_max_hours), damit man einen
    langen Patchlauf verfolgen kann. Jede andere Seite verlangt dann eine neue Anmeldung.
    """
    sess = request.session
    if not sess.get("uid") or int(time.time()) - sess.get("login_at", 0) > settings.session_max_hours * 3600:
        raise HTTPException(status_code=401, detail="Sitzung abgelaufen.")
    user = CurrentUser(id=sess["uid"], oid=sess["oid"], name=sess.get("name", ""), upn=sess.get("upn", ""),
                       roles=sess.get("roles", []))
    if user.level < 1:
        raise HTTPException(status_code=403, detail="Für diese Aktion fehlt die nötige Rolle.")
    return user


def require(level: int):
    def dep(request: Request) -> CurrentUser:
        user = current_user(request)
        if user.level < level:
            raise HTTPException(status_code=403, detail="Für diese Aktion fehlt die nötige Rolle.")
        return user
    return dep


require_reader = require(1)
require_admin = require(2)
require_owner = require(3)


def csrf_token(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        request.session["csrf"] = tok
    return tok


async def verify_csrf(request: Request) -> None:
    form = await request.form()
    sent = form.get("csrf_token", "")
    expected = request.session.get("csrf", "")
    if not expected or not secrets.compare_digest(str(sent), expected):
        raise HTTPException(status_code=400, detail="Ungültiges Formular-Token. Bitte Seite neu laden.")
