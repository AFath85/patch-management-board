"""Weboberfläche und Routen des Patchportals."""
from __future__ import annotations

import csv
import io
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from . import ansible_routes, audit
from .auth import (ROLE_LABEL, ROLE_LEVEL, CurrentUser, LoginRequired, client_ip, csrf_token, msal_app,
                   require_admin, require_owner, require_reader, require_reader_passive, verify_csrf)
from .config import settings
from .crypto import CryptoError, build_aad, get_wrapper, seal, unseal, Sealed
from .db import get_db
from .guacamole import GuacamoleConfigError, build_launch_url
from .maintenance import describe as describe_window, next_window, parse_hhmm
from .models import (OS_FAMILIES, PATCH_CLASSES, PATCH_HOOKS, PATCH_SCOPES, PRIORITIES, PROTECTION_NEEDS,
                     REBOOT_POLICIES, WEEKDAYS, AuditEvent, ChangeFreeze, Credential, DailyStat, Finding, Job,
                     MaintenanceWindow, PatchHistoryEntry, PendingUpdate, ScanRun, System, User, Vulnerability)
from .models import GROUP_POLICY_FIELDS, PATCH_RUN_STATES, PatchRun, SystemGroup, apply_group_policy
from .patching import proxmox, service as patching, snapshots
from .patching.executor import PatchError
from .scanner.history import fixed_cves
from .priority import rank

log = logging.getLogger("portal")
BASE = Path(__file__).parent

app = FastAPI(title="Patchportal", docs_url=None, redoc_url=None, openapi_url=None)
if not settings.secret_key or len(settings.secret_key) < 32:
    raise RuntimeError("SECRET_KEY fehlt oder ist zu kurz (mind. 32 Zeichen).")
app.add_middleware(SessionMiddleware, secret_key=settings.secret_key, session_cookie="patchportal",
                   max_age=settings.session_max_hours * 3600, same_site="lax", https_only=settings.cookie_secure)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")
TZ = ZoneInfo(settings.timezone)


def fmt_dt(dt: datetime | None, with_time: bool = True) -> str:
    if not dt:
        return "–"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(TZ).strftime("%d.%m.%Y %H:%M" if with_time else "%d.%m.%Y")


def aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def fmt_since(dt: datetime | None) -> str:
    """Vergangene Zeit seit dt, z. B. „45 s“, „12 min“ oder „1 h 05 min“."""
    if dt is None:
        return "–"
    sec = max(0, int((datetime.now(timezone.utc) - aware(dt)).total_seconds()))
    if sec < 60:
        return f"{sec} s"
    return f"{sec // 60} min" if sec < 3600 else f"{sec // 3600} h {sec % 3600 // 60:02d} min"


templates.env.filters["dt"] = fmt_dt
templates.env.filters["since"] = fmt_since
templates.env.filters["d"] = lambda dt: fmt_dt(dt, False)
templates.env.filters["num"] = lambda x, n=1: "–" if x is None else f"{x:.{n}f}".replace(".", ",")
templates.env.filters["pct"] = lambda x: "–" if x is None else f"{x * 100:.1f} %".replace(".", ",")
templates.env.filters["fromjson"] = lambda s: json.loads(s or "{}")
templates.env.filters["window_text"] = lambda w: describe_window(w) if w else "–"
templates.env.globals.update(PATCH_RUN_STATES=PATCH_RUN_STATES)
templates.env.globals.update(PATCH_CLASSES=PATCH_CLASSES, PATCH_SCOPES=PATCH_SCOPES, REBOOT_POLICIES=REBOOT_POLICIES,
                             PATCH_HOOKS=PATCH_HOOKS, WEEKDAYS=WEEKDAYS)
templates.env.globals.update(PRIORITIES=PRIORITIES, PROTECTION_NEEDS=PROTECTION_NEEDS, OS_FAMILIES=OS_FAMILIES,
                             ACTION_LABELS=audit.ACTION_LABELS, ROLE_LABEL=ROLE_LABEL, auth_mode=settings.auth_mode,
                             aware=aware)


def render(request: Request, name: str, user: CurrentUser | None = None, status_code: int = 200, **ctx):
    ctx.update(request=request, user=user, csrf=csrf_token(request), now=datetime.now(timezone.utc),
               flash=request.session.pop("flash", None))
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)


def flash(request: Request, msg: str, kind: str = "ok") -> None:
    request.session["flash"] = {"msg": msg, "kind": kind}


def redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def actor_kwargs(user: CurrentUser, request: Request) -> dict:
    return {"actor": user.upn or user.name, "actor_oid": user.oid, "source_ip": client_ip(request)}


@app.exception_handler(LoginRequired)
async def _login_required(request: Request, exc: LoginRequired):
    if request.method == "GET":
        request.session["next"] = str(request.url.path)
    return redirect("/login")


@app.exception_handler(HTTPException)
async def _http_error(request: Request, exc: HTTPException):
    return render(request, "error.html", status_code=exc.status_code, code=exc.status_code, detail=exc.detail)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                            "frame-ancestors 'none'; form-action 'self' https://login.microsoftonline.com")
    resp.headers.setdefault("Cache-Control", "no-store")
    return resp


@app.get("/healthz", response_class=PlainTextResponse)
def healthz():
    return "ok"


# ---------------- Anmeldung ----------------

def _establish_session(request: Request, db: Session, oid: str, name: str, upn: str, roles: list[str]) -> None:
    user = db.execute(select(User).where(User.oid == oid)).scalar()
    if user is None:
        user = User(oid=oid)
        db.add(user)
    user.display_name, user.upn, user.roles = name, upn, ",".join(roles)
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    now = int(time.time())
    nxt = request.session.get("next", "/")
    request.session.clear()
    request.session.update(uid=user.id, oid=oid, name=name, upn=upn, roles=roles, login_at=now, seen_at=now,
                           next=nxt)
    audit.log_event(db, "auth.login", actor=upn or name, actor_oid=oid, source_ip=client_ip(request),
                    details={"rollen": roles})


@app.get("/login")
def login(request: Request):
    if settings.auth_mode == "dev":
        return render(request, "login_dev.html")
    flow = msal_app().initiate_auth_code_flow(scopes=[], redirect_uri=settings.redirect_uri)
    request.session["flow"] = flow
    return RedirectResponse(flow["auth_uri"], status_code=302)


@app.post("/login/dev")
def login_dev(request: Request, name: str = Form(...), role: str = Form(...), db: Session = Depends(get_db),
              _=Depends(verify_csrf)):
    if settings.auth_mode != "dev":
        raise HTTPException(404)
    if role not in ROLE_LEVEL:
        raise HTTPException(400, "Unbekannte Rolle")
    _establish_session(request, db, oid=f"dev-{name.lower()}", name=name, upn=f"{name.lower()}@dev.local",
                       roles=[role])
    return redirect(request.session.pop("next", "/") or "/")


@app.get("/auth/callback")
def auth_callback(request: Request, db: Session = Depends(get_db)):
    if settings.auth_mode != "entra":
        raise HTTPException(404)
    flow = request.session.pop("flow", None)
    if not flow:
        return redirect("/login")
    try:
        result = msal_app().acquire_token_by_auth_code_flow(flow, dict(request.query_params))
    except ValueError:
        return redirect("/login")
    if "error" in result:
        raise HTTPException(401, f"Anmeldung fehlgeschlagen: {result.get('error_description', result['error'])}")
    claims = result.get("id_token_claims", {})
    if claims.get("tid") != settings.entra_tenant_id:
        raise HTTPException(401, "Falscher Mandant.")
    roles = [r for r in claims.get("roles", []) if r in ROLE_LEVEL]
    oid, name = claims.get("oid", ""), claims.get("name", "")
    upn = claims.get("preferred_username", "")
    if not roles:
        audit.log_event(db, "auth.denied", actor=upn, actor_oid=oid, source_ip=client_ip(request),
                        details={"grund": "keine Portal-Rolle zugewiesen"})
        raise HTTPException(403, "Ihrem Konto ist keine Portal-Rolle zugewiesen. Bitte an die IT wenden.")
    _establish_session(request, db, oid=oid, name=name, upn=upn, roles=roles)
    return redirect(request.session.pop("next", "/") or "/")


@app.post("/logout")
def logout(request: Request, db: Session = Depends(get_db), _=Depends(verify_csrf)):
    if request.session.get("uid"):
        audit.log_event(db, "auth.logout", actor=request.session.get("upn", ""),
                        actor_oid=request.session.get("oid", ""), source_ip=client_ip(request))
    request.session.clear()
    if settings.auth_mode == "entra":
        return redirect(f"{settings.entra_authority}/oauth2/v2.0/logout?post_logout_redirect_uri="
                        f"{settings.public_base_url}/abgemeldet")
    return redirect("/abgemeldet")


@app.get("/abgemeldet", response_class=HTMLResponse)
def logged_out(request: Request):
    return render(request, "logged_out.html")


# ---------------- Dashboard ----------------

@app.get("/")
def dashboard(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    open_q = select(Finding).where(Finding.resolved_at.is_(None))
    counts = dict(db.execute(select(Finding.priority, func.count()).where(Finding.resolved_at.is_(None))
                             .group_by(Finding.priority)).all())
    overdue = db.execute(select(func.count()).select_from(Finding).where(
        Finding.resolved_at.is_(None), Finding.due_at < now)).scalar() or 0
    systems = list(db.execute(select(System).order_by(System.name)).scalars())
    reboot = [s for s in systems if s.reboot_required]
    failed = [s for s in systems if s.scan_enabled and s.last_scan_status == "fehler"]
    third_party = [s for s in systems if any(u.third_party for u in s.updates)]
    # Top-CVEs
    rows = db.execute(select(Vulnerability, func.count(func.distinct(Finding.system_id)), func.min(Finding.priority))
                      .join(Finding, Finding.cve_id == Vulnerability.cve_id)
                      .where(Finding.resolved_at.is_(None)).group_by(Vulnerability.cve_id)).all()
    prio_of = {}
    for f in db.execute(open_q).scalars():
        prio_of[f.cve_id] = min(prio_of.get(f.cve_id, "niedrig"), f.priority, key=rank)
    top = sorted(rows, key=lambda r: (rank(prio_of.get(r[0].cve_id, "niedrig")), not r[0].kev, -(r[0].epss or 0),
                                      -(r[0].cvss_score or 0)))[:15]
    top = [(v, n, prio_of.get(v.cve_id, "niedrig")) for v, n, _ in top]
    # Verlauf 90 Tage
    since = (now - timedelta(days=90)).date()
    history = list(db.execute(select(DailyStat).where(DailyStat.day >= since).order_by(DailyStat.day)).scalars())
    last_run = db.execute(select(ScanRun).order_by(ScanRun.id.desc()).limit(1)).scalar()
    sys_counts = {}
    for sid, prio, n in db.execute(select(Finding.system_id, Finding.priority, func.count())
                                   .where(Finding.resolved_at.is_(None)).group_by(Finding.system_id, Finding.priority)):
        sys_counts.setdefault(sid, {})[prio] = n
    return render(request, "dashboard.html", user, counts=counts, overdue=overdue, systems=systems, reboot=reboot,
                  failed=failed, top=top, chart=build_chart(history), history=history, last_run=last_run,
                  sys_counts=sys_counts, third_party=third_party, **_activity(db))


def _activity(db: Session) -> dict:
    """Was der Worker gerade tut: laufende und wartende Patchläufe, laufender Scan, zuletzt beendeter Lauf."""
    runs = list(db.execute(select(PatchRun).where(PatchRun.status.in_(patching.ACTIVE_STATES))
                           .order_by(PatchRun.id)).scalars())
    # Bricht der Worker mitten im Scan ab, bleibt der Eintrag auf „laeuft“ stehen. Alte Einträge deshalb ignorieren.
    since = datetime.now(timezone.utc) - timedelta(hours=2)
    scan = db.execute(select(ScanRun).where(ScanRun.status == "laeuft", ScanRun.started_at > since)
                      .order_by(ScanRun.id.desc()).limit(1)).scalar()
    last = db.execute(select(PatchRun).where(PatchRun.finished_at.is_not(None))
                      .order_by(PatchRun.finished_at.desc()).limit(1)).scalar()
    return {"active_runs": sorted(runs, key=lambda r: r.status != "laeuft"), "active_scan": scan,
            "last_patch_run": last}


# Ausschnitte für app/static/live.js. Ohne render(), damit weder Sitzung noch Flash-Meldung verändert werden.

@app.get("/live/activity")
def live_activity(request: Request, _: CurrentUser = Depends(require_reader_passive), db: Session = Depends(get_db)):
    return templates.TemplateResponse(request, "_activity.html", _activity(db))


@app.get("/live/patch-runs/{run_id}")
def live_patch_run(run_id: int, request: Request, _: CurrentUser = Depends(require_reader_passive),
                   db: Session = Depends(get_db)):
    run = db.get(PatchRun, run_id)
    if not run:
        raise HTTPException(404, "Patchlauf nicht gefunden.")
    return templates.TemplateResponse(request, "_run_live.html", {"run": run}, headers={"X-Live-State": run.status})


CHART_COLORS = {"kritisch": "#dc3c3d", "hoch": "#f18a59", "mittel": "#d99a0b", "niedrig": "#8a8a8a"}


def build_chart(history: list[DailyStat]) -> dict | None:
    """Liniendiagramm der offenen Findings je Priorität (serverseitig als SVG-Geometrie)."""
    if len(history) < 2:
        return None
    w, h, pl, pr, pt, pb = 1100, 260, 40, 100, 12, 28
    maxv = max(max(d.kritisch, d.hoch, d.mittel, d.niedrig) for d in history) or 1
    step = 10 ** max(0, len(str(maxv)) - 1)
    maxv = ((maxv // step) + 1) * step
    n = len(history)

    def x(i): return pl + (w - pl - pr) * i / (n - 1)
    def y(v): return pt + (h - pt - pb) * (1 - v / maxv)

    series = []
    for p in PRIORITIES:
        vals = [getattr(d, p) for d in history]
        pts = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(vals))
        series.append({"name": p, "color": CHART_COLORS[p], "points": pts, "last": vals[-1],
                       "lx": x(n - 1) + 8, "ly": y(vals[-1]),
                       "dots": [{"x": x(i), "y": y(v), "v": v, "d": history[i].day.strftime("%d.%m.%Y")}
                                for i, v in enumerate(vals)]})
    # Beschriftungen am Linienende entzerren
    placed = sorted(series, key=lambda s: s["ly"])
    for i in range(1, len(placed)):
        if placed[i]["ly"] - placed[i - 1]["ly"] < 13:
            placed[i]["ly"] = placed[i - 1]["ly"] + 13
    ticks = [{"v": maxv * k // 4, "y": y(maxv * k / 4)} for k in range(5)]
    xlabels = [{"x": x(i), "t": history[i].day.strftime("%d.%m.")} for i in sorted({0, n // 2, n - 1})]
    return {"w": w, "h": h, "series": series, "ticks": ticks, "xlabels": xlabels, "pl": pl, "pr": pr,
            "base": y(0)}


# ---------------- Systeme ----------------

@app.get("/systems")
def systems_list(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db)):
    systems = list(db.execute(select(System).order_by(System.name)).scalars())
    sys_counts = {}
    for sid, prio, n in db.execute(select(Finding.system_id, Finding.priority, func.count())
                                   .where(Finding.resolved_at.is_(None)).group_by(Finding.system_id, Finding.priority)):
        sys_counts.setdefault(sid, {})[prio] = n
    upd = dict(db.execute(select(PendingUpdate.system_id, func.count()).group_by(PendingUpdate.system_id)).all())
    freezes, now_utc = _freezes(db), datetime.now(timezone.utc)
    windows = {s.id: next_window(s.maintenance_window, now_utc, TZ, freezes) for s in systems}
    return render(request, "systems.html", user, systems=systems, sys_counts=sys_counts, upd=upd, windows=windows)


def _policy_from_form(form, db: Session) -> dict:
    """Patch-Einstellungen (GROUP_POLICY_FIELDS) aus dem System- oder Gruppenformular lesen und prüfen."""
    patch_class = form.get("patch_class", "manuell")
    scope = form.get("patch_scope", "sicherheit")
    reboot = form.get("reboot_policy", "ankuendigen")
    if patch_class not in PATCH_CLASSES or scope not in PATCH_SCOPES or reboot not in REBOOT_POLICIES:
        raise HTTPException(400, "Ungültige Auswahl bei der Patch-Steuerung.")
    window_id = None
    if form.get("maintenance_window_id"):
        try:
            window_id = int(form.get("maintenance_window_id"))
        except ValueError:
            raise HTTPException(400, "Ungültiges Wartungsfenster.")
        if not db.get(MaintenanceWindow, window_id):
            raise HTTPException(400, "Wartungsfenster existiert nicht.")
    if patch_class == "kritisch" and not window_id:
        raise HTTPException(400, "Die Patch-Klasse „kritisch“ braucht ein Wartungsfenster.")
    try:
        lead = int(form.get("notify_lead_hours") or 24)
    except ValueError:
        raise HTTPException(400, "Der Vorlauf muss eine Zahl sein.")
    emails = ", ".join(e.strip() for e in re.split(r"[,;\s]+", form.get("notify_emails") or "") if e.strip())
    for e in emails.split(", ") if emails else []:
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", e):
            raise HTTPException(400, f"Ungültige Mailadresse: {e}")
    return {"patch_class": patch_class, "maintenance_window_id": window_id, "patch_scope": scope,
            "reboot_policy": reboot,
            # Kritische Systeme werden immer nur nach Freigabe gepatcht
            "approval_required": patch_class == "kritisch" or form.get("approval_required") == "on",
            "notify_emails": emails, "notify_lead_hours": max(0, min(lead, 336))}


def _system_from_form(s: System, form, db: Session) -> dict:
    changes = {}

    def setf(attr, val):
        old = getattr(s, attr)
        if old != val:
            changes[attr] = {"alt": old, "neu": val}
            setattr(s, attr, val)

    name = (form.get("name") or "").strip()
    address = (form.get("address") or "").strip()
    if not name or not address:
        raise HTTPException(400, "Name und Adresse sind Pflichtfelder.")
    os_family = form.get("os_family", "linux")
    prot = form.get("protection_need", "normal")
    if os_family not in OS_FAMILIES or prot not in PROTECTION_NEEDS:
        raise HTTPException(400, "Ungültige Auswahl.")
    try:
        ssh_port, rdp_port = int(form.get("ssh_port") or 22), int(form.get("rdp_port") or 3389)
    except ValueError:
        raise HTTPException(400, "Ports müssen Zahlen sein.")
    setf("name", name[:120])
    setf("address", address[:255])
    setf("os_family", os_family)
    setf("ssh_enabled", form.get("ssh_enabled") == "on")
    setf("ssh_port", ssh_port)
    setf("rdp_enabled", form.get("rdp_enabled") == "on")
    setf("rdp_port", rdp_port)
    setf("scan_enabled", form.get("scan_enabled") == "on")
    setf("internet_exposed", form.get("internet_exposed") == "on")
    setf("protection_need", prot)
    setf("owner_contact", (form.get("owner_contact") or "").strip()[:255])
    setf("notes", (form.get("notes") or "").strip())

    # Gruppe und Patch-Steuerung
    group = None
    if form.get("group_id"):
        group = db.get(SystemGroup, int(form["group_id"])) if form["group_id"].isdigit() else None
        if not group:
            raise HTTPException(400, "Gruppe existiert nicht.")
    inherit = group is not None and form.get("group_policy") == "on"
    policy = {f: getattr(group, f) for f in GROUP_POLICY_FIELDS} if inherit else _policy_from_form(form, db)
    vmid_raw = (form.get("proxmox_vmid") or "").strip()
    try:
        vmid = int(vmid_raw) if vmid_raw else None
    except ValueError:
        raise HTTPException(400, "Proxmox-VMID muss eine Zahl sein.")
    snapshot = form.get("snapshot_before") == "on"
    if snapshot and vmid is None:
        raise HTTPException(400, "Für einen Snapshot vor dem Patchen wird die Proxmox-VMID benötigt.")
    setf("group_id", group.id if group else None)
    setf("group_policy", inherit)
    for attr, val in policy.items():
        setf(attr, val)
    setf("snapshot_before", snapshot)
    setf("proxmox_vmid", vmid)
    setf("patch_hooks", ",".join(h for h in PATCH_HOOKS if h in form.getlist("patch_hooks")))
    return changes


def _apply_vm_password(s: System, form, changes: dict) -> None:
    """VM-Passwort versiegelt speichern. Leeres Feld = unverändert. Der Wert erscheint nie im Audit-Log."""
    from .patching.secrets import seal_vm_password
    pw = form.get("vm_password") or ""
    had = bool(s.vm_password_sealed)
    if form.get("vm_password_clear") == "on" and s.vm_password_sealed:
        s.vm_password_sealed = ""
        changes["vm_passwort"] = {"alt": "hinterlegt", "neu": "entfernt"}
    elif pw:
        if len(pw) > 256:
            raise HTTPException(400, "VM-Passwort ist zu lang.")
        try:
            s.vm_password_sealed = seal_vm_password(s.id, pw)
        except CryptoError:
            raise HTTPException(500, "VM-Passwort konnte nicht verschlüsselt werden (CREDENTIAL_MASTER_KEY prüfen).")
        changes["vm_passwort"] = {"alt": "hinterlegt" if had else "leer", "neu": "neu gesetzt"}


def _windows(db: Session) -> list[MaintenanceWindow]:
    return list(db.execute(select(MaintenanceWindow).order_by(MaintenanceWindow.name)).scalars())


def _freezes(db: Session) -> list[ChangeFreeze]:
    return list(db.execute(select(ChangeFreeze).order_by(ChangeFreeze.start_date)).scalars())


@app.get("/systems/new")
def system_new(request: Request, user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db),
               group: int | None = None):
    return render(request, "system_form.html", user, s=System(
        ssh_enabled=True, ssh_port=22, rdp_port=3389, scan_enabled=True, os_family="linux", protection_need="normal",
        patch_class="manuell", patch_scope="sicherheit", reboot_policy="ankuendigen", approval_required=True,
        snapshot_before=False, patch_hooks="", vm_password_sealed="", notify_emails="", notify_lead_hours=24,
        group_id=group, group_policy=True), is_new=True, windows=_windows(db), groups=_groups(db))


@app.post("/systems/new")
async def system_create(request: Request, user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db),
                        _=Depends(verify_csrf)):
    form = await request.form()
    s = System()
    changes = _system_from_form(s, form, db)
    db.add(s)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(400, "Ein System mit diesem Namen existiert bereits.")
    _apply_vm_password(s, form, changes)
    audit.log_event(db, "system.create", system=s, details={k: v["neu"] for k, v in changes.items()},
                    **actor_kwargs(user, request))
    flash(request, f"System {s.name} angelegt.")
    return redirect(f"/systems/{s.id}")


def _get_system(db: Session, system_id: int) -> System:
    s = db.get(System, system_id)
    if not s:
        raise HTTPException(404, "System nicht gefunden.")
    return s


@app.get("/systems/{system_id}")
def system_detail(system_id: int, request: Request, user: CurrentUser = Depends(require_reader),
                  db: Session = Depends(get_db), show: str = "offen"):
    s = _get_system(db, system_id)
    fq = select(Finding).where(Finding.system_id == s.id)
    fq = fq.where(Finding.resolved_at.is_(None)) if show == "offen" else fq.where(Finding.resolved_at.is_not(None))
    findings = sorted(db.execute(fq).scalars(), key=lambda f: (rank(f.priority),
                      aware(f.due_at) or datetime.max.replace(tzinfo=timezone.utc), f.cve_id))
    updates = list(db.execute(select(PendingUpdate).where(PendingUpdate.system_id == s.id)
                              .order_by(PendingUpdate.is_security.desc(), PendingUpdate.package)).scalars())
    creds = list(db.execute(select(Credential).where(Credential.system_id == s.id, Credential.user_id == user.id))
                 .scalars())
    events = list(db.execute(select(AuditEvent).where(AuditEvent.system_id == s.id)
                             .order_by(AuditEvent.id.desc()).limit(50)).scalars())
    jobs = list(db.execute(select(Job).where(Job.system_id == s.id).order_by(Job.id.desc()).limit(5)).scalars())
    nxt = next_window(s.maintenance_window, datetime.now(timezone.utc), TZ, _freezes(db))
    history = list(db.execute(select(PatchHistoryEntry).where(PatchHistoryEntry.system_id == s.id)
                              .order_by(PatchHistoryEntry.ts.desc(), PatchHistoryEntry.package).limit(300)).scalars())
    resolved = list(db.execute(select(Finding).where(Finding.system_id == s.id, Finding.resolved_at.is_not(None)))
                    .scalars())
    hist_cves = {h.id: fixed_cves(h, resolved) for h in history}
    hist_total = db.execute(select(func.count()).select_from(PatchHistoryEntry)
                            .where(PatchHistoryEntry.system_id == s.id)).scalar_one()
    third_party = [u for u in updates if u.third_party]
    runs = list(db.execute(select(PatchRun).where(PatchRun.system_id == s.id).order_by(PatchRun.id.desc())
                           .limit(10)).scalars())
    return render(request, "system_detail.html", user, s=s, runs=runs, patch_blocker=patching.manual_blocker(s),
                  auto_blocker=patching.auto_blocker(s),
                  relevant=len(patching.relevant_updates(db, s, s.patch_scope)), findings=findings, updates=updates, third_party=third_party,
                  creds={c.protocol: c for c in creds}, events=events, jobs=jobs, show=show, next_window=nxt,
                  history=_group_history(history), hist_cves=hist_cves, hist_total=hist_total)


def _group_history(entries: list[PatchHistoryEntry]) -> list[dict]:
    """Fasst Einträge zu Vorgängen (gleicher Zeitpunkt/Transaktion) zusammen."""
    groups: list[dict] = []
    for e in entries:
        if groups and groups[-1]["key"] == e.transaction_key:
            groups[-1]["entries"].append(e)
        else:
            groups.append({"key": e.transaction_key, "ts": e.ts, "source": e.source, "requested_by": e.requested_by,
                           "command": e.command, "via_portal": e.via_portal, "entries": [e]})
    return groups


@app.get("/systems/{system_id}/edit")
def system_edit(system_id: int, request: Request, user: CurrentUser = Depends(require_owner),
                db: Session = Depends(get_db)):
    return render(request, "system_form.html", user, s=_get_system(db, system_id), is_new=False, windows=_windows(db),
                  groups=_groups(db))


@app.post("/systems/{system_id}/edit")
async def system_update(system_id: int, request: Request, user: CurrentUser = Depends(require_owner),
                        db: Session = Depends(get_db), _=Depends(verify_csrf)):
    s = _get_system(db, system_id)
    form = await request.form()
    old_address = s.address
    changes = _system_from_form(s, form, db)
    if s.address != old_address:
        s.ssh_host_key_fingerprint = ""  # neue Adresse: Hostschlüssel neu lernen
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(400, "Ein System mit diesem Namen existiert bereits.")
    _apply_vm_password(s, form, changes)
    if changes:
        audit.log_event(db, "system.update", system=s, details=changes, **actor_kwargs(user, request))
    else:
        db.commit()
    flash(request, "Änderungen gespeichert.")
    return redirect(f"/systems/{s.id}")


@app.post("/systems/{system_id}/delete")
def system_delete(system_id: int, request: Request, user: CurrentUser = Depends(require_owner),
                  db: Session = Depends(get_db), _=Depends(verify_csrf)):
    s = _get_system(db, system_id)
    name, sid = s.name, s.id
    db.delete(s)
    db.flush()
    audit.log_event(db, "system.delete", system_id=sid, system_name=name, details={"name": name},
                    **actor_kwargs(user, request))
    flash(request, f"System {name} gelöscht.")
    return redirect("/systems")


@app.post("/systems/{system_id}/hostkey-reset")
def hostkey_reset(system_id: int, request: Request, user: CurrentUser = Depends(require_owner),
                  db: Session = Depends(get_db), _=Depends(verify_csrf)):
    s = _get_system(db, system_id)
    old = s.ssh_host_key_fingerprint
    s.ssh_host_key_fingerprint = ""
    audit.log_event(db, "hostkey.reset", system=s, details={"alt": old}, **actor_kwargs(user, request))
    flash(request, "Hostschlüssel zurückgesetzt. Der nächste Scan lernt ihn neu.")
    return redirect(f"/systems/{s.id}")


@app.post("/systems/{system_id}/scan")
def system_scan(system_id: int, request: Request, user: CurrentUser = Depends(require_admin),
                db: Session = Depends(get_db), _=Depends(verify_csrf)):
    s = _get_system(db, system_id)
    job = Job(kind="scan_system", system_id=s.id, requested_by=user.upn or user.name)
    db.add(job)
    db.flush()
    audit.log_event(db, "job.queue", system=s, details={"auftrag": job.id, "art": "scan_system"},
                    **actor_kwargs(user, request))
    flash(request, "Scan eingereiht. Das Ergebnis erscheint in ein bis zwei Minuten.")
    return redirect(f"/systems/{s.id}")


@app.post("/systems/{system_id}/note")
def system_note(system_id: int, request: Request, text: str = Form(...), user: CurrentUser = Depends(require_admin),
                db: Session = Depends(get_db), _=Depends(verify_csrf)):
    s = _get_system(db, system_id)
    text = text.strip()
    if not text:
        raise HTTPException(400, "Der Vermerk ist leer.")
    audit.log_event(db, "note", system=s, details={"text": text[:4000]}, **actor_kwargs(user, request))
    flash(request, "Vermerk gespeichert.")
    return redirect(f"/systems/{s.id}#verlauf")


# ---------------- Zugangsdaten ----------------

@app.post("/systems/{system_id}/credentials")
async def credential_save(system_id: int, request: Request, user: CurrentUser = Depends(require_admin),
                          db: Session = Depends(get_db), _=Depends(verify_csrf)):
    s = _get_system(db, system_id)
    form = await request.form()
    protocol = form.get("protocol", "")
    if protocol not in ("ssh", "rdp"):
        raise HTTPException(400, "Ungültiges Protokoll.")
    username = (form.get("username") or "").strip()
    password = form.get("password") or ""
    private_key = (form.get("private_key") or "").strip()
    passphrase = form.get("passphrase") or ""
    domain = (form.get("domain") or "").strip()
    if not username or not (password or private_key):
        raise HTTPException(400, "Benutzername und Passwort oder SSH-Schlüssel sind erforderlich.")
    if private_key and protocol != "ssh":
        raise HTTPException(400, "SSH-Schlüssel nur für SSH.")
    secret = {"private_key": private_key, "passphrase": passphrase} if private_key else {"password": password}
    aad = build_aad(user.oid, s.id, protocol)
    try:
        sealed = seal(get_wrapper(), secret, aad)
    except CryptoError as exc:
        raise HTTPException(500, str(exc))
    cred = db.execute(select(Credential).where(Credential.user_id == user.id, Credential.system_id == s.id,
                                               Credential.protocol == protocol)).scalar()
    if cred is None:
        cred = Credential(user_id=user.id, system_id=s.id, protocol=protocol)
        db.add(cred)
    cred.username, cred.domain = username[:255], domain[:255]
    cred.secret_type = "ssh_key" if private_key else "password"
    cred.ciphertext, cred.nonce, cred.wrapped_key, cred.key_id = (sealed.ciphertext, sealed.nonce,
                                                                  sealed.wrapped_key, sealed.key_id)
    db.flush()
    audit.log_event(db, "credential.save", system=s, details={"protokoll": protocol, "benutzer": username,
                                                              "art": cred.secret_type}, **actor_kwargs(user, request))
    flash(request, f"Zugangsdaten für {protocol.upper()} gespeichert.")
    return redirect(f"/systems/{s.id}")


@app.post("/systems/{system_id}/credentials/{protocol}/delete")
def credential_delete(system_id: int, protocol: str, request: Request, user: CurrentUser = Depends(require_admin),
                      db: Session = Depends(get_db), _=Depends(verify_csrf)):
    s = _get_system(db, system_id)
    cred = db.execute(select(Credential).where(Credential.user_id == user.id, Credential.system_id == s.id,
                                               Credential.protocol == protocol)).scalar()
    if cred:
        db.delete(cred)
        db.flush()
        audit.log_event(db, "credential.delete", system=s, details={"protokoll": protocol},
                        **actor_kwargs(user, request))
    flash(request, "Zugangsdaten gelöscht.")
    return redirect(f"/systems/{s.id}")


@app.post("/systems/{system_id}/connect/{protocol}")
def connect(system_id: int, protocol: str, request: Request, user: CurrentUser = Depends(require_admin),
            db: Session = Depends(get_db), _=Depends(verify_csrf)):
    s = _get_system(db, system_id)
    if protocol not in ("ssh", "rdp") or not getattr(s, f"{protocol}_enabled"):
        raise HTTPException(400, f"{protocol.upper()} ist für dieses System nicht freigeschaltet.")
    cred = db.execute(select(Credential).where(Credential.user_id == user.id, Credential.system_id == s.id,
                                               Credential.protocol == protocol)).scalar()
    if not cred:
        raise HTTPException(400, "Bitte zuerst eigene Zugangsdaten für dieses System hinterlegen.")
    aad = build_aad(user.oid, s.id, protocol)
    try:
        secret = unseal(get_wrapper(), Sealed(cred.ciphertext, cred.nonce, cred.wrapped_key, cred.key_id), aad)
        audit.log_event(db, "credential.decrypt", system=s, commit=False, details={"protokoll": protocol},
                        **actor_kwargs(user, request))
        url = build_launch_url(s, protocol, cred.username, secret, cred.domain, user.upn or user.name)
    except (CryptoError, GuacamoleConfigError) as exc:
        db.rollback()
        raise HTTPException(500, str(exc))
    audit.log_event(db, "session.start", system=s, details={
        "protokoll": protocol, "zielbenutzer": cred.username,
        "aufzeichnung": settings.guac_recording_enabled}, **actor_kwargs(user, request))
    return redirect(url)


# ---------------- Findings / CVEs ----------------

@app.get("/findings")
def findings_list(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db),
                  priority: str = "", system: int | None = None, status: str = "offen", q: str = "",
                  kev: str = ""):
    stmt = select(Finding, Vulnerability, System).join(Vulnerability).join(System)
    if status == "offen":
        stmt = stmt.where(Finding.resolved_at.is_(None))
    elif status == "behoben":
        stmt = stmt.where(Finding.resolved_at.is_not(None))
    elif status == "ueberfaellig":
        stmt = stmt.where(Finding.resolved_at.is_(None), Finding.due_at < datetime.now(timezone.utc))
    if priority in PRIORITIES:
        stmt = stmt.where(Finding.priority == priority)
    if system:
        stmt = stmt.where(Finding.system_id == system)
    if kev == "1":
        stmt = stmt.where(Vulnerability.kev.is_(True))
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(Finding.cve_id.ilike(like), Finding.package.ilike(like)))
    rows = sorted(db.execute(stmt.limit(2000)).all(),
                  key=lambda r: (rank(r[0].priority), not r[1].kev, -(r[1].epss or 0), r[2].name))
    systems = list(db.execute(select(System).order_by(System.name)).scalars())
    return render(request, "findings.html", user, rows=rows, systems=systems,
                  f={"priority": priority, "system": system, "status": status, "q": q, "kev": kev})


@app.get("/cves/{cve_id}")
def cve_detail(cve_id: str, request: Request, user: CurrentUser = Depends(require_reader),
               db: Session = Depends(get_db)):
    v = db.get(Vulnerability, cve_id)
    if not v:
        raise HTTPException(404, "CVE nicht bekannt.")
    rows = db.execute(select(Finding, System).join(System).where(Finding.cve_id == cve_id)
                      .order_by(Finding.resolved_at.is_not(None), System.name)).all()
    return render(request, "cve.html", user, v=v, rows=rows)


# ---------------- Audit ----------------

def _audit_query(system: int | None, action: str, actor: str, days: int):
    stmt = select(AuditEvent)
    if system:
        stmt = stmt.where(AuditEvent.system_id == system)
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    if actor:
        stmt = stmt.where(AuditEvent.actor.ilike(f"%{actor}%"))
    if days:
        stmt = stmt.where(AuditEvent.ts >= datetime.now(timezone.utc) - timedelta(days=days))
    return stmt.order_by(AuditEvent.id.desc())


@app.get("/audit")
def audit_list(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db),
               system: int | None = None, action: str = "", actor: str = "", days: int = 30):
    events = list(db.execute(_audit_query(system, action, actor, days).limit(500)).scalars())
    systems = list(db.execute(select(System).order_by(System.name)).scalars())
    return render(request, "audit.html", user, events=events, systems=systems,
                  f={"system": system, "action": action, "actor": actor, "days": days})


@app.get("/audit/export.csv")
def audit_export(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db),
                 system: int | None = None, action: str = "", actor: str = "", days: int = 365):
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["id", "zeit", "benutzer", "quell_ip", "system", "aktion", "details", "hash", "vorheriger_hash"])
    for ev in db.execute(_audit_query(system, action, actor, days)).scalars():
        w.writerow([ev.id, fmt_dt(ev.ts), ev.actor, ev.source_ip, ev.system_name, ev.action, ev.details, ev.hash,
                    ev.prev_hash])
    data = "\ufeff" + buf.getvalue()
    fname = f"audit-{datetime.now(TZ).strftime('%Y%m%d-%H%M')}.csv"
    return StreamingResponse(iter([data]), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.post("/audit/verify")
def audit_verify(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db),
                 _=Depends(verify_csrf)):
    ok, n, bad = audit.verify_chain(db)
    if ok:
        flash(request, f"Hash-Kette geprüft: {n} Einträge, keine Manipulation erkannt.")
    else:
        flash(request, f"Hash-Kette unterbrochen bei Eintrag {bad}. Bitte sofort prüfen!", "error")
    return redirect("/audit")


# ---------------- Scans / Aufträge ----------------

@app.get("/scans")
def scans(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db)):
    runs = list(db.execute(select(ScanRun).order_by(ScanRun.id.desc()).limit(30)).scalars())
    jobs = list(db.execute(select(Job).order_by(Job.id.desc()).limit(30)).scalars())
    return render(request, "scans.html", user, runs=runs, jobs=jobs, scan_cron=settings.scan_cron,
                  kev_cron=settings.kev_check_cron, mail_mode=settings.mail_mode, mail_to=settings.mail_to)


@app.post("/scans/run")
def scans_run(request: Request, kind: str = Form(...), user: CurrentUser = Depends(require_admin),
              db: Session = Depends(get_db), _=Depends(verify_csrf)):
    if kind not in ("scan_all", "send_report", "kev_check"):
        raise HTTPException(400, "Unbekannter Auftrag.")
    job = Job(kind=kind, requested_by=user.upn or user.name)
    db.add(job)
    db.flush()
    audit.log_event(db, "job.queue", details={"auftrag": job.id, "art": kind}, **actor_kwargs(user, request))
    flash(request, "Auftrag eingereiht.")
    return redirect("/scans")


# ---------------- Gruppen ----------------

def _groups(db: Session) -> list[SystemGroup]:
    return list(db.execute(select(SystemGroup).order_by(SystemGroup.name)).scalars())


def _get_group(db: Session, group_id: int) -> SystemGroup:
    g = db.get(SystemGroup, group_id)
    if not g:
        raise HTTPException(404, "Gruppe nicht gefunden.")
    return g


def _group_form(request: Request, db: Session, user: CurrentUser, g: SystemGroup, is_new: bool):
    systems = list(db.execute(select(System).order_by(System.name)).scalars())
    return render(request, "group_form.html", user, g=g, is_new=is_new, systems=systems, windows=_windows(db))


async def _save_group(request: Request, db: Session, user: CurrentUser, g: SystemGroup) -> RedirectResponse:
    """Speichert Gruppe und Mitglieder und gibt die Einstellungen an alle Mitglieder weiter, die sie übernehmen."""
    form = await request.form()
    is_new = g.id is None
    name = (form.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "Name ist ein Pflichtfeld.")
    new = {"name": name[:120], "description": (form.get("description") or "").strip(), **_policy_from_form(form, db)}
    changes = {k: {"alt": getattr(g, k), "neu": v} for k, v in new.items() if getattr(g, k) != v}
    for k, v in new.items():
        setattr(g, k, v)
    if is_new:
        db.add(g)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(400, "Eine Gruppe mit diesem Namen existiert bereits.")

    wanted = {int(x) for x in form.getlist("system_ids") if x.isdigit()}
    system_changes: list[tuple[System, dict]] = []
    for s in db.execute(select(System).order_by(System.name)).scalars():
        ch = {}
        if s.id in wanted and s.group_id != g.id:
            ch["group_id"] = {"alt": s.group_id, "neu": g.id}
            if not s.group_policy:
                ch["group_policy"] = {"alt": False, "neu": True}
            s.group_id, s.group_policy = g.id, True
        elif s.id not in wanted and s.group_id == g.id:
            ch["group_id"] = {"alt": g.id, "neu": None}
            if s.group_policy:
                ch["group_policy"] = {"alt": True, "neu": False}
            s.group_id, s.group_policy = None, False
        if s.group_id == g.id and s.group_policy:
            ch.update(apply_group_policy(s, g))
        if ch:
            system_changes.append((s, ch))
    db.flush()
    kw = actor_kwargs(user, request)
    if changes or is_new:
        audit.log_event(db, "group.create" if is_new else "group.update", commit=False, details={
            "gruppe": g.name, **({k: v["neu"] for k, v in changes.items()} if is_new else changes)}, **kw)
    for s, ch in system_changes:
        audit.log_event(db, "system.update", system=s, commit=False, details={"ueber_gruppe": g.name, **ch}, **kw)
    db.commit()
    flash(request, f"Gruppe {g.name} gespeichert, {len(system_changes)} "
                   f"System{'' if len(system_changes) == 1 else 'e'} angepasst.")
    return redirect(f"/groups/{g.id}")


@app.get("/groups")
def groups_list(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db)):
    groups, freezes, now_utc = _groups(db), _freezes(db), datetime.now(timezone.utc)
    windows = {g.id: next_window(g.maintenance_window, now_utc, TZ, freezes) for g in groups}
    return render(request, "groups.html", user, groups=groups, windows=windows)


@app.get("/groups/new")
def group_new(request: Request, user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db)):
    return _group_form(request, db, user, SystemGroup(
        patch_class="manuell", patch_scope="sicherheit", reboot_policy="ankuendigen", approval_required=True,
        notify_emails="", notify_lead_hours=24), is_new=True)


@app.post("/groups/new")
async def group_create(request: Request, user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db),
                       _=Depends(verify_csrf)):
    return await _save_group(request, db, user, SystemGroup())


@app.get("/groups/{group_id}")
def group_detail(group_id: int, request: Request, user: CurrentUser = Depends(require_reader),
                 db: Session = Depends(get_db)):
    g = _get_group(db, group_id)
    members = [{"s": s, "blocker": patching.group_member_blocker(db, s), "auto_blocker": patching.auto_blocker(s),
                "relevant": len(patching.relevant_updates(db, s, s.patch_scope))} for s in g.systems]
    runs = list(db.execute(select(PatchRun).where(PatchRun.group_id == g.id).order_by(PatchRun.id.desc())
                           .limit(20)).scalars())
    return render(request, "group_detail.html", user, g=g, members=members, runs=runs,
                  patchable=[m for m in members if not m["blocker"]],
                  next_window=next_window(g.maintenance_window, datetime.now(timezone.utc), TZ, _freezes(db)))


@app.get("/groups/{group_id}/edit")
def group_edit(group_id: int, request: Request, user: CurrentUser = Depends(require_owner),
               db: Session = Depends(get_db)):
    return _group_form(request, db, user, _get_group(db, group_id), is_new=False)


@app.post("/groups/{group_id}/edit")
async def group_update(group_id: int, request: Request, user: CurrentUser = Depends(require_owner),
                       db: Session = Depends(get_db), _=Depends(verify_csrf)):
    return await _save_group(request, db, user, _get_group(db, group_id))


@app.post("/groups/{group_id}/delete")
def group_delete(group_id: int, request: Request, user: CurrentUser = Depends(require_owner),
                 db: Session = Depends(get_db), _=Depends(verify_csrf)):
    g = _get_group(db, group_id)
    name, members = g.name, list(g.systems)
    for s in members:
        s.group_id, s.group_policy = None, False
    db.execute(update(PatchRun).where(PatchRun.group_id == g.id).values(group_id=None))
    db.flush()
    db.expire(g)
    db.delete(g)
    db.flush()
    audit.log_event(db, "group.delete", details={"gruppe": name, "systeme": [s.name for s in members]},
                    **actor_kwargs(user, request))
    flash(request, f"Gruppe {name} gelöscht. Die Systeme behalten ihre bisherigen Einstellungen.")
    return redirect("/groups")


@app.post("/groups/{group_id}/patch")
def group_patch(group_id: int, request: Request, reason: str = Form(""), confirm: str = Form(""),
                user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db), _=Depends(verify_csrf)):
    g = _get_group(db, group_id)
    if confirm != "on":
        raise HTTPException(400, "Bitte bestätigen, dass die Systeme der Gruppe jetzt gepatcht werden dürfen.")
    try:
        runs, skipped = patching.queue_group(db, g, user.upn or user.name, reason, actor_kwargs(user, request))
    except PatchError as exc:
        raise HTTPException(400, str(exc))
    msg = f"{len(runs)} Patchl{'auf' if len(runs) == 1 else 'äufe'} für Gruppe {g.name} eingeplant."
    if len(runs) > 1:
        msg += " Die Systeme werden nacheinander gepatcht."
    if skipped:
        msg += " Übersprungen: " + ", ".join(s.name for s, _ in skipped) + "."
    flash(request, msg)
    return redirect(f"/groups/{g.id}")


# ---------------- Wartungsfenster und Sperrzeiten ----------------

@app.get("/maintenance")
def maintenance(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db),
                edit: int | None = None):
    windows, freezes = _windows(db), _freezes(db)
    now_utc = datetime.now(timezone.utc)
    from .maintenance import occurrences
    upcoming = {w.id: occurrences(w, now_utc, TZ, freezes, limit=3) for w in windows}
    editing = db.get(MaintenanceWindow, edit) if edit else None
    return render(request, "maintenance.html", user, windows=windows, freezes=freezes, upcoming=upcoming,
                  editing=editing, today=datetime.now(TZ).date())


def _window_from_form(w: MaintenanceWindow, form) -> dict:
    name = (form.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "Name ist ein Pflichtfeld.")
    days = sorted({int(d) for d in form.getlist("weekdays") if d.isdigit() and 0 <= int(d) <= 6})
    if not days:
        raise HTTPException(400, "Mindestens einen Wochentag wählen.")
    try:
        start = parse_hhmm(form.get("start_time") or "")
        duration = int(form.get("duration_minutes") or 0)
    except ValueError as exc:
        raise HTTPException(400, str(exc) if "HH:MM" in str(exc) else "Dauer muss eine Zahl sein.")
    if not 15 <= duration <= 24 * 60:
        raise HTTPException(400, "Dauer zwischen 15 und 1440 Minuten wählen.")
    new = {"name": name[:120], "weekdays": ",".join(map(str, days)), "start_time": start.strftime("%H:%M"),
           "duration_minutes": duration, "active": form.get("active") == "on",
           "description": (form.get("description") or "").strip()}
    changes = {}
    for k, v in new.items():
        if getattr(w, k) != v:
            changes[k] = {"alt": getattr(w, k), "neu": v}
            setattr(w, k, v)
    return changes


@app.post("/maintenance/windows")
async def window_save(request: Request, user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db),
                      _=Depends(verify_csrf)):
    form = await request.form()
    wid = form.get("id")
    w = db.get(MaintenanceWindow, int(wid)) if wid and wid.isdigit() else MaintenanceWindow()
    if w is None:
        raise HTTPException(404, "Wartungsfenster nicht gefunden.")
    is_new = w.id is None
    changes = _window_from_form(w, form)
    if is_new:
        db.add(w)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(400, "Ein Wartungsfenster mit diesem Namen existiert bereits.")
    if changes:
        audit.log_event(db, "maintenance.create" if is_new else "maintenance.update",
                        details={"fenster": w.name, **({k: v["neu"] for k, v in changes.items()} if is_new else changes)},
                        **actor_kwargs(user, request))
    else:
        db.commit()
    flash(request, f"Wartungsfenster {w.name} gespeichert.")
    return redirect("/maintenance")


@app.post("/maintenance/windows/{window_id}/delete")
def window_delete(window_id: int, request: Request, user: CurrentUser = Depends(require_owner),
                  db: Session = Depends(get_db), _=Depends(verify_csrf)):
    w = db.get(MaintenanceWindow, window_id)
    if not w:
        raise HTTPException(404, "Wartungsfenster nicht gefunden.")
    crit = ([s.name for s in w.systems if s.patch_class == "kritisch"]
            + [f"Gruppe {g.name}" for g in w.groups if g.patch_class == "kritisch"])
    if crit:
        raise HTTPException(400, "Wird noch von kritischen Systemen genutzt: " + ", ".join(crit))
    name, affected = w.name, [s.name for s in w.systems]
    for s in w.systems:
        s.maintenance_window_id = None
    for g in w.groups:
        g.maintenance_window_id = None
    db.delete(w)
    db.flush()
    audit.log_event(db, "maintenance.delete", details={"fenster": name, "systeme_ohne_fenster": affected},
                    **actor_kwargs(user, request))
    flash(request, f"Wartungsfenster {name} gelöscht.")
    return redirect("/maintenance")


@app.post("/maintenance/freezes")
def freeze_create(request: Request, name: str = Form(...), start_date: str = Form(...), end_date: str = Form(...),
                  user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db), _=Depends(verify_csrf)):
    from datetime import date as _date
    try:
        sd, ed = _date.fromisoformat(start_date), _date.fromisoformat(end_date)
    except ValueError:
        raise HTTPException(400, "Ungültiges Datum.")
    if ed < sd:
        raise HTTPException(400, "Ende liegt vor dem Beginn.")
    f = ChangeFreeze(name=name.strip()[:120] or "Sperrzeit", start_date=sd, end_date=ed)
    db.add(f)
    db.flush()
    audit.log_event(db, "freeze.create", details={"name": f.name, "von": sd.isoformat(), "bis": ed.isoformat()},
                    **actor_kwargs(user, request))
    flash(request, f"Sperrzeit {f.name} angelegt.")
    return redirect("/maintenance")


@app.post("/maintenance/freezes/{freeze_id}/delete")
def freeze_delete(freeze_id: int, request: Request, user: CurrentUser = Depends(require_owner),
                  db: Session = Depends(get_db), _=Depends(verify_csrf)):
    f = db.get(ChangeFreeze, freeze_id)
    if not f:
        raise HTTPException(404, "Sperrzeit nicht gefunden.")
    details = {"name": f.name, "von": f.start_date.isoformat(), "bis": f.end_date.isoformat()}
    db.delete(f)
    db.flush()
    audit.log_event(db, "freeze.delete", details=details, **actor_kwargs(user, request))
    flash(request, "Sperrzeit gelöscht.")
    return redirect("/maintenance")


# ---------------- Patch-Historie (ISMS-Nachweis) ----------------

_HIST_ACTIONS = {"upgrade": "Aktualisiert", "install": "Installiert", "remove": "Entfernt", "downgrade": "Zurückgestuft",
                 "reinstall": "Neu installiert"}
templates.env.globals.update(HIST_ACTIONS=_HIST_ACTIONS)


def _history_csv(db: Session, system_ids: list[int] | None, since: datetime | None, until: datetime | None) -> str:
    q = select(PatchHistoryEntry, System).join(System, System.id == PatchHistoryEntry.system_id)
    if system_ids:
        q = q.where(PatchHistoryEntry.system_id.in_(system_ids))
    if since:
        q = q.where(PatchHistoryEntry.ts >= since)
    if until:
        q = q.where(PatchHistoryEntry.ts < until)
    q = q.order_by(System.name, PatchHistoryEntry.ts, PatchHistoryEntry.package)
    rows = db.execute(q).all()
    sids = {s.id for _, s in rows}
    resolved: dict[int, list[Finding]] = {}
    if sids:
        for f in db.execute(select(Finding).where(Finding.system_id.in_(sids), Finding.resolved_at.is_not(None))).scalars():
            resolved.setdefault(f.system_id, []).append(f)
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["system", "adresse", "patch_klasse", "zeitpunkt", "aktion", "paket", "quellpaket", "version_alt",
                "version_neu", "behobene_cves", "ausgeloest_von", "befehl", "quelle", "ueber_portal", "erfasst_am"])
    for e, s in rows:
        w.writerow([s.name, s.address, s.patch_class, fmt_dt(e.ts), _HIST_ACTIONS.get(e.action, e.action), e.package,
                    e.source_package, e.old_version, e.new_version, " ".join(fixed_cves(e, resolved.get(s.id, []))),
                    e.requested_by, e.command, e.source, "ja" if e.via_portal else "nein", fmt_dt(e.imported_at)])
    return "\ufeff" + buf.getvalue()


def _parse_day(value: str, end: bool = False) -> datetime | None:
    if not value:
        return None
    from datetime import date as _date
    try:
        d = _date.fromisoformat(value)
    except ValueError:
        raise HTTPException(400, "Datum bitte als JJJJ-MM-TT angeben.")
    if end:
        d += timedelta(days=1)
    return datetime.combine(d, datetime.min.time(), tzinfo=TZ).astimezone(timezone.utc)


def _csv_response(data: str, fname: str) -> StreamingResponse:
    return StreamingResponse(iter([data]), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.get("/systems/{system_id}/patch-history.csv")
def system_history_csv(system_id: int, request: Request, user: CurrentUser = Depends(require_reader),
                       db: Session = Depends(get_db), von: str = "", bis: str = ""):
    s = _get_system(db, system_id)
    data = _history_csv(db, [s.id], _parse_day(von), _parse_day(bis, end=True))
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", s.name)
    return _csv_response(data, f"patch-historie-{safe}-{datetime.now(TZ).strftime('%Y%m%d')}.csv")


@app.get("/patch-history.csv")
def history_csv(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db),
                von: str = "", bis: str = ""):
    data = _history_csv(db, None, _parse_day(von), _parse_day(bis, end=True))
    return _csv_response(data, f"patch-historie-alle-{datetime.now(TZ).strftime('%Y%m%d')}.csv")


# ---------------- Patchläufe ----------------

@app.post("/systems/{system_id}/patch")
def system_patch(system_id: int, request: Request, reason: str = Form(""), confirm: str = Form(""),
                 user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db), _=Depends(verify_csrf)):
    s = _get_system(db, system_id)
    if confirm != "on":
        raise HTTPException(400, "Bitte bestätigen, dass das System jetzt gepatcht werden darf.")
    try:
        run = patching.queue_manual(db, s, user.upn or user.name, reason, actor_kwargs(user, request))
    except PatchError as exc:
        raise HTTPException(400, str(exc))
    flash(request, f"Patchlauf {run.id} eingeplant. Er startet in wenigen Sekunden.")
    return redirect(f"/patch-runs/{run.id}")


# ---------------- Snapshots ----------------

def _pending_state(pending: dict) -> str:
    return ",".join(str(j.id) for j in sorted(pending.values(), key=lambda j: j.id)) or "keine"


@app.get("/snapshots")
def snapshot_list(request: Request, system: int | None = None, user: CurrentUser = Depends(require_reader),
                  db: Session = Depends(get_db)):
    only = _get_system(db, system) if system is not None else None
    entries, error = [], ""
    if not proxmox.configured():
        error = "Die Proxmox-API ist nicht konfiguriert. Anleitung: docs/INSTALLATION.md, Abschnitt 7b."
    else:
        try:
            entries = snapshots.overview(db, system)
        except proxmox.ProxmoxError as exc:
            error = str(exc)
    pending, failed = snapshots.recent_jobs(db)
    runs = {(vmid, name): rid for rid, vmid, name in db.execute(
        select(PatchRun.id, PatchRun.snapshot_vmid, PatchRun.snapshot_name).where(PatchRun.snapshot_name != ""))}
    return render(request, "snapshots.html", user, entries=entries, error=error, only=only, pending=pending,
                  failed=failed, pending_state=_pending_state(pending), runs=runs, keep=settings.snapshot_keep_count,
                  keep_days=settings.snapshot_keep_days)


@app.get("/live/snapshots")
def live_snapshots(request: Request, _: CurrentUser = Depends(require_reader_passive), db: Session = Depends(get_db)):
    pending, _failed = snapshots.recent_jobs(db)
    return templates.TemplateResponse(request, "_snapshots_live.html", {"pending": pending},
                                      headers={"X-Live-State": _pending_state(pending)})


@app.post("/systems/{system_id}/snapshots/delete")
def snapshot_delete(system_id: int, request: Request, name: str = Form(...), confirm: str = Form(""),
                    only: str = Form(""), user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db),
                    _=Depends(verify_csrf)):
    s = _get_system(db, system_id)
    if confirm != "on":
        raise HTTPException(400, "Bitte bestätigen, dass der Snapshot gelöscht werden darf.")
    try:
        snapshots.queue_delete(db, s, name, user.upn or user.name, actor_kwargs(user, request))
    except PatchError as exc:
        raise HTTPException(400, str(exc))
    flash(request, f"Snapshot {name} von {s.name} wird gelöscht.")
    return redirect(f"/snapshots?system={s.id}" if only else "/snapshots")


@app.get("/patch-runs")
def patch_runs(request: Request, user: CurrentUser = Depends(require_reader), db: Session = Depends(get_db)):
    runs = list(db.execute(select(PatchRun).order_by(PatchRun.id.desc()).limit(200)).scalars())
    return render(request, "patch_runs.html", user, runs=runs)


@app.get("/patch-runs/{run_id}")
def patch_run_detail(run_id: int, request: Request, user: CurrentUser = Depends(require_reader),
                     db: Session = Depends(get_db)):
    run = db.get(PatchRun, run_id)
    if not run:
        raise HTTPException(404, "Patchlauf nicht gefunden.")
    changes = list(db.execute(select(PatchHistoryEntry).where(PatchHistoryEntry.patch_run_id == run.id)
                              .order_by(PatchHistoryEntry.package)).scalars())
    resolved = list(db.execute(select(Finding).where(Finding.system_id == run.system_id,
                                                     Finding.resolved_at.is_not(None))).scalars())
    return render(request, "patch_run.html", user, run=run, changes=changes,
                  cves={e.id: fixed_cves(e, resolved) for e in changes})


@app.post("/patch-runs/{run_id}/cancel")
def patch_run_cancel(run_id: int, request: Request, user: CurrentUser = Depends(require_owner),
                     db: Session = Depends(get_db), _=Depends(verify_csrf)):
    run = db.get(PatchRun, run_id)
    if not run:
        raise HTTPException(404, "Patchlauf nicht gefunden.")
    if run.status != "wartend":
        raise HTTPException(400, "Nur wartende Läufe können abgebrochen werden.")
    run.status, run.finished_at = "abgebrochen", datetime.now(timezone.utc)
    run.summary = f"Vor dem Start abgebrochen von {user.upn or user.name}."
    db.flush()
    audit.log_event(db, "patch.cancel", system=run.system, details={"lauf": run.id}, **actor_kwargs(user, request))
    flash(request, f"Patchlauf {run.id} abgebrochen.")
    return redirect(f"/patch-runs/{run.id}")


# ---------------- Ansible-Konfiguration ----------------

app.include_router(ansible_routes.build_router(render, flash, redirect, actor_kwargs))
