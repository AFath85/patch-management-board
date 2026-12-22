"""Mailversand über Microsoft Graph (Exchange Online) oder SMTP sowie Aufbau der Berichte."""
from __future__ import annotations

import logging
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

import httpx
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .models import Finding, ScanRun, System, Vulnerability
from .priority import rank

log = logging.getLogger(__name__)

_env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates" / "mail"),
                   autoescape=select_autoescape(["html"]))

PRIO_LABEL = {"kritisch": "KRITISCH", "hoch": "HOCH", "mittel": "MITTEL", "niedrig": "NIEDRIG"}
PRIO_ADJ = {"kritisch": "kritische", "hoch": "hohe", "mittel": "mittlere", "niedrig": "niedrige"}


class MailError(Exception):
    pass


def _graph_token() -> str:
    import msal
    client_id = settings.mail_client_id or settings.entra_client_id
    secret = settings.mail_client_secret or settings.entra_client_secret
    app = msal.ConfidentialClientApplication(client_id, authority=settings.entra_authority, client_credential=secret)
    res = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
    if "access_token" not in res:
        raise MailError(f"Graph-Token nicht erhalten: {res.get('error_description') or res}")
    return res["access_token"]


def send_mail(subject: str, html: str, to: list[str] | None = None) -> None:
    to = to or settings.mail_to
    if settings.mail_mode == "none":
        log.info("Mailversand deaktiviert (MAIL_MODE=none). Betreff: %s", subject)
        return
    if not to or not settings.mail_from:
        raise MailError("MAIL_FROM und MAIL_TO müssen gesetzt sein.")
    if settings.mail_mode == "graph":
        token = _graph_token()
        body = {
            "message": {
                "subject": subject,
                "body": {"contentType": "HTML", "content": html},
                "toRecipients": [{"emailAddress": {"address": a}} for a in to],
            },
            "saveToSentItems": False,
        }
        r = httpx.post(f"https://graph.microsoft.com/v1.0/users/{settings.mail_from}/sendMail",
                       json=body, headers={"Authorization": f"Bearer {token}"}, timeout=30)
        if r.status_code >= 300:
            raise MailError(f"Graph sendMail fehlgeschlagen ({r.status_code}): {r.text[:500]}")
    elif settings.mail_mode == "smtp":
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = subject, settings.mail_from, ", ".join(to)
        msg.set_content("Dieser Bericht ist als HTML formatiert.")
        msg.add_alternative(html, subtype="html")
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=30) as s:
            if settings.smtp_starttls:
                s.starttls()
            if settings.smtp_user:
                s.login(settings.smtp_user, settings.smtp_password)
            s.send_message(msg)
    else:
        raise MailError(f"Unbekannter MAIL_MODE {settings.mail_mode}")


def _open_findings(db: Session):
    rows = db.execute(select(Finding, Vulnerability, System).join(Vulnerability).join(System)
                      .where(Finding.resolved_at.is_(None))).all()
    return sorted(rows, key=lambda r: (rank(r[0].priority), -(r[1].epss or 0), r[2].name))


def build_daily_report(db: Session, run: ScanRun | None = None) -> tuple[str, str, bool]:
    """Rückgabe: (Betreff, HTML, enthält_Findings)."""
    now = datetime.now(timezone.utc)
    rows = _open_findings(db)
    since = run.started_at if run else None
    new_rows = [r for r in rows if since and _aware(r[0].first_seen) >= _aware(since) and r[0].priority in ("kritisch", "hoch")]
    overdue = [r for r in rows if r[0].due_at and _aware(r[0].due_at) < now]
    counts = {p: sum(1 for r in rows if r[0].priority == p) for p in ("kritisch", "hoch", "mittel", "niedrig")}
    systems = list(db.execute(select(System).order_by(System.name)).scalars())
    per_system = []
    for s in systems:
        srows = [r for r in rows if r[2].id == s.id]
        per_system.append({"s": s, "counts": {p: sum(1 for r in srows if r[0].priority == p) for p in counts}})
    failed = [s for s in systems if s.scan_enabled and s.last_scan_status == "fehler"]

    top = next((p for p in ("kritisch", "hoch", "mittel", "niedrig") if counts[p]), None)
    if top:
        n_sys = len({r[2].id for r in rows if r[0].priority == top})
        kev_sys = len({r[2].id for r in rows if r[1].kev})
        subject = f"[{PRIO_LABEL[top]}] Patch-Bericht: {counts[top]} {PRIO_ADJ[top]} Findings auf {n_sys} System(en)"
        if kev_sys:
            subject = f"[{PRIO_LABEL[top]}] {kev_sys} System(e) mit aktiv ausgenutzten Schwachstellen (KEV)"
    else:
        subject = "[OK] Patch-Bericht: keine offenen Findings"
    if failed:
        subject += f", {len(failed)} System(e) nicht gescannt"
    html = _env.get_template("daily.html").render(
        new_rows=new_rows, overdue=overdue[:50], counts=counts, per_system=per_system, failed=failed,
        run=run, base_url=settings.public_base_url, now=now,
    )
    return subject, html, bool(rows or failed)


def build_kev_alert(rows) -> tuple[str, str]:
    systems = sorted({r[2].name for r in rows})
    subject = f"[SOFORT] Neue aktiv ausgenutzte Schwachstelle (KEV) auf {len(systems)} System(en)"
    html = _env.get_template("kev.html").render(rows=rows, base_url=settings.public_base_url)
    return subject, html


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _local(dt: datetime) -> str:
    from zoneinfo import ZoneInfo
    return _aware(dt).astimezone(ZoneInfo(settings.timezone)).strftime("%d.%m.%Y %H:%M")


def build_patch_announcement(system, start: datetime, end: datetime, updates) -> tuple[str, str]:
    subject = f"Wartung angekündigt: {system.name} am {_local(start)}"
    html = _env.get_template("patch_announce.html").render(
        s=system, start=_local(start), end=_local(end), updates=updates, base_url=settings.public_base_url)
    return subject, html


def build_patch_result(db: Session, run) -> tuple[str, str]:
    from .models import PATCH_RUN_STATES, PatchHistoryEntry
    label = {"ok": "OK", "warnung": "WARNUNG", "fehler": "FEHLER", "abgebrochen": "ABGEBROCHEN"}.get(run.status, run.status)
    subject = f"[{label}] Patchlauf {run.id} auf {run.system.name}"
    changes = list(db.execute(select(PatchHistoryEntry).where(PatchHistoryEntry.patch_run_id == run.id)
                              .order_by(PatchHistoryEntry.package)).scalars())
    html = _env.get_template("patch_result.html").render(
        run=run, s=run.system, state=PATCH_RUN_STATES.get(run.status, run.status), changes=changes[:200],
        more=max(0, len(changes) - 200), started=_local(run.started_at) if run.started_at else "–",
        finished=_local(run.finished_at) if run.finished_at else "–", base_url=settings.public_base_url)
    return subject, html
