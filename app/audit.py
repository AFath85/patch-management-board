"""Audit-Log: nur anfügen, jeder Eintrag enthält den Hash des vorigen (Hash-Kette)."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .models import AuditEvent

# Lesbare Bezeichnungen für die Oberfläche
ACTION_LABELS = {
    "auth.login": "Anmeldung",
    "auth.logout": "Abmeldung",
    "auth.denied": "Anmeldung abgelehnt",
    "system.create": "System angelegt",
    "system.update": "System geändert",
    "system.delete": "System gelöscht",
    "group.create": "Gruppe angelegt",
    "group.update": "Gruppe geändert",
    "group.delete": "Gruppe gelöscht",
    "credential.save": "Zugangsdaten gespeichert",
    "credential.delete": "Zugangsdaten gelöscht",
    "credential.decrypt": "Zugangsdaten entschlüsselt",
    "session.start": "Sitzung gestartet",
    "scan.system": "Scan System",
    "scan.run": "Scan-Lauf",
    "job.queue": "Auftrag eingereiht",
    "note": "Manueller Vermerk",
    "mail.report": "Tagesbericht versendet",
    "mail.kev": "KEV-Sofortmeldung versendet",
    "hostkey.mismatch": "SSH-Hostschlüssel geändert",
    "hostkey.reset": "SSH-Hostschlüssel zurückgesetzt",
    "maintenance.create": "Wartungsfenster angelegt",
    "maintenance.update": "Wartungsfenster geändert",
    "maintenance.delete": "Wartungsfenster gelöscht",
    "freeze.create": "Sperrzeit angelegt",
    "freeze.delete": "Sperrzeit gelöscht",
    "patch.queue": "Patchlauf eingeplant",
    "patch.start": "Patchlauf gestartet",
    "patch.finish": "Patchlauf beendet",
    "patch.cancel": "Patchlauf abgebrochen",
    "patch.announce": "Wartung angekündigt",
    "ansible.update": "Ansible-Konfiguration geändert",
    "snapshot.create": "Snapshot angelegt",
    "snapshot.delete": "Snapshot gelöscht",
}

_ADVISORY_LOCK_ID = 727211  # beliebig, nur für Serialisierung der Hash-Kette


def _ts_str(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).isoformat(timespec="microseconds")


def compute_hash(ev: AuditEvent) -> str:
    payload = json.dumps({
        "prev": ev.prev_hash,
        "ts": _ts_str(ev.ts),
        "actor": ev.actor,
        "actor_oid": ev.actor_oid,
        "ip": ev.source_ip,
        "system_id": ev.system_id,
        "system_name": ev.system_name,
        "action": ev.action,
        "details": ev.details,
    }, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()


def log_event(db: Session, action: str, *, actor: str = "system", actor_oid: str = "", source_ip: str = "",
              system=None, system_id: int | None = None, system_name: str = "", details: dict | None = None,
              commit: bool = True) -> AuditEvent:
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _ADVISORY_LOCK_ID})
    last = db.execute(select(AuditEvent.hash).order_by(AuditEvent.id.desc()).limit(1)).scalar()
    if system is not None:
        system_id, system_name = system.id, system.name
    ev = AuditEvent(
        ts=datetime.now(timezone.utc), actor=actor, actor_oid=actor_oid, source_ip=source_ip,
        system_id=system_id, system_name=system_name, action=action,
        details=json.dumps(details or {}, ensure_ascii=False, sort_keys=True, default=str),
        prev_hash=last or "",
    )
    ev.hash = compute_hash(ev)
    db.add(ev)
    if commit:
        db.commit()
    else:
        db.flush()
    return ev


def verify_chain(db: Session) -> tuple[bool, int, int | None]:
    """Prüft die gesamte Kette. Rückgabe: (ok, geprüfte Einträge, ID des ersten fehlerhaften Eintrags)."""
    prev = ""
    count = 0
    for ev in db.execute(select(AuditEvent).order_by(AuditEvent.id)).scalars():
        count += 1
        if ev.prev_hash != prev or compute_hash(ev) != ev.hash:
            return False, count, ev.id
        prev = ev.hash
    return True, count, None
