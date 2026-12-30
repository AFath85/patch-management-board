"""Snapshots im Portal: Übersicht pro VM, Löschen auf Wunsch und Aufbewahrung der Portal-Snapshots (Alter und Anzahl)."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..config import settings
from ..models import Job, PatchRun, System
from . import proxmox
from .executor import PatchError

log = logging.getLogger(__name__)

JOB_KIND = "snapshot_delete"
# Bricht der Worker mitten im Auftrag ab, bleibt dieser auf „laeuft“ stehen. Ältere Aufträge gelten nicht mehr als offen.
_JOB_STALE = timedelta(minutes=30)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _run_active_on_vm(db: Session, vmid: int) -> bool:
    return db.execute(select(PatchRun.id).join(System, PatchRun.system_id == System.id).where(
        System.proxmox_vmid == vmid, PatchRun.status == "laeuft").limit(1)).first() is not None


def recent_jobs(db: Session) -> tuple[dict[tuple[int, str], Job], dict[tuple[int, str], Job]]:
    """Löschaufträge je (VMID, Snapshot): offene und solche, deren letzter Versuch in den letzten 24 h fehlschlug."""
    now = _now()
    latest: dict[tuple[int, str], Job] = {}
    for job in db.execute(select(Job).where(Job.kind == JOB_KIND, Job.created_at > now - timedelta(hours=24))
                          .order_by(Job.id)).scalars():
        p = json.loads(job.params or "{}")
        latest[(p.get("vmid"), p.get("snapshot"))] = job
    pending, failed = {}, {}
    for key, job in latest.items():
        since = job.started_at or job.created_at
        since = since if since.tzinfo else since.replace(tzinfo=timezone.utc)
        if job.status == "wartend" or (job.status == "laeuft" and now - since < _JOB_STALE):
            pending[key] = job
        elif job.status in ("fehler", "laeuft"):
            failed[key] = job
    return pending, failed


def overview(db: Session, system_id: int | None = None, proxmox_factory=None) -> list[dict]:
    """Alle Systeme mit VMID samt Snapshots (neueste zuerst). Fehler einer VM stehen in deren Eintrag."""
    q = select(System).where(System.proxmox_vmid.is_not(None)).order_by(System.name)
    if system_id is not None:
        q = q.where(System.id == system_id)
    systems = list(db.execute(q).scalars())
    if not systems:
        return []
    px = (proxmox_factory or (lambda: proxmox.Proxmox(timeout=10)))()
    try:
        guests = px.guests()
        out = []
        for s in systems:
            entry = {"system": s, "vm_name": "", "node": "", "snapshots": [], "error": ""}
            out.append(entry)
            guest = guests.get(s.proxmox_vmid)
            if not guest:
                entry["error"] = f"VMID {s.proxmox_vmid} nicht gefunden oder Token ohne VM.Audit-Recht."
                continue
            entry["vm_name"], entry["node"] = guest.get("name", ""), guest["node"]
            try:
                entry["snapshots"] = px.snapshots(guest["node"], s.proxmox_vmid)[::-1]
            except proxmox.ProxmoxError as exc:
                entry["error"] = str(exc)
        return out
    finally:
        px.close()


def queue_delete(db: Session, system: System, name: str, actor: str, actor_kw: dict | None = None) -> Job:
    if not proxmox.configured():
        raise PatchError("Die Proxmox-API ist nicht konfiguriert.")
    if system.proxmox_vmid is None:
        raise PatchError("Für dieses System ist keine Proxmox-VMID eingetragen.")
    if not proxmox.valid_snapshot_name(name):
        raise PatchError("Ungültiger Snapshot-Name.")
    if _run_active_on_vm(db, system.proxmox_vmid):
        raise PatchError("Auf dieser VM läuft gerade ein Patchlauf. Bitte danach löschen.")
    if (system.proxmox_vmid, name) in recent_jobs(db)[0]:
        raise PatchError("Dieser Snapshot wird bereits gelöscht.")
    # Die VMID gehört in den Auftrag: Wird sie am System geändert, darf keine andere VM getroffen werden.
    job = Job(kind=JOB_KIND, system_id=system.id, requested_by=actor,
              params=json.dumps({"vmid": system.proxmox_vmid, "snapshot": name}))
    db.add(job)
    db.flush()
    audit.log_event(db, "job.queue", system=system, details={
        "auftrag": job.id, "art": JOB_KIND, "vmid": system.proxmox_vmid, "snapshot": name},
        **(actor_kw or {"actor": actor}))
    return job


def _mark_deleted(db: Session, vmid: int, name: str, at: datetime) -> PatchRun | None:
    run = db.execute(select(PatchRun).where(PatchRun.snapshot_vmid == vmid, PatchRun.snapshot_name == name,
                                            PatchRun.snapshot_deleted_at.is_(None))).scalars().first()
    if run:
        run.snapshot_deleted_at = at
    return run


def run_delete_job(db: Session, job: Job, proxmox_factory=None) -> str:
    """Wird vom Worker ausgeführt."""
    p = json.loads(job.params)
    vmid, name = int(p["vmid"]), p["snapshot"]
    if _run_active_on_vm(db, vmid):
        raise PatchError("Auf dieser VM läuft gerade ein Patchlauf. Bitte danach löschen.")
    px = (proxmox_factory or proxmox.Proxmox)()
    try:
        node = px.find_node(vmid)
        if name in [s["name"] for s in px.snapshots(node, vmid)]:
            px.delete_snapshot(node, vmid, name, manual=True)
            result = f"Snapshot {name} von VM {vmid} gelöscht."
        else:
            result = f"Snapshot {name} von VM {vmid} war in Proxmox schon nicht mehr vorhanden."
    finally:
        px.close()
    run = _mark_deleted(db, vmid, name, _now())
    audit.log_event(db, "snapshot.delete", actor=job.requested_by, system=job.system, commit=False, details={
        "auftrag": job.id, "snapshot": name, "vmid": vmid, "ausloeser": "manuell", "ergebnis": result,
        **({"lauf": run.id} if run else {})})
    return result


def prune_vm(db: Session, px, vmid: int, system: System | None = None) -> list[str]:
    """Löscht Portal-Snapshots der VM, die älter als SNAPSHOT_KEEP_DAYS sind oder über SNAPSHOT_KEEP_COUNT hinausgehen.

    Das Ergebnis des Patchlaufs spielt keine Rolle. Nach Ablauf der Tage fällt auch der letzte Snapshot weg.

    Maßgeblich ist die Liste in Proxmox, nicht die Datenbank. Snapshots, die nicht vom Portal stammen, zählen nicht
    mit und werden nie automatisch gelöscht.
    """
    node = px.find_node(vmid)
    snaps = px.snapshots(node, vmid)
    portal = [s for s in snaps if proxmox.is_portal_snapshot(s["name"])]
    surplus = {s["name"] for s in portal[:-settings.snapshot_keep_count]}
    cutoff = _now() - timedelta(days=settings.snapshot_keep_days)
    expired = {s["name"] for s in portal
               if settings.snapshot_keep_days and s.get("created") and s["created"] < cutoff}
    # In Proxmox von Hand entfernte Snapshots auch im Patchlauf als gelöscht führen
    present = {s["name"] for s in snaps}
    for run in db.execute(select(PatchRun).where(PatchRun.snapshot_vmid == vmid, PatchRun.snapshot_name != "",
                                                 PatchRun.snapshot_deleted_at.is_(None))).scalars():
        if run.snapshot_name not in present:
            run.snapshot_deleted_at = _now()
    done = []
    try:
        for name in [s["name"] for s in portal if s["name"] in surplus | expired]:
            px.delete_snapshot(node, vmid, name)
            run = _mark_deleted(db, vmid, name, _now())
            audit.log_event(db, "snapshot.delete", system=run.system if run else system, commit=False, details={
                "snapshot": name, "vmid": vmid, "ausloeser": (
                    f"Aufbewahrung: älter als {settings.snapshot_keep_days} Tage" if name in expired
                    else f"Aufbewahrung: höchstens {settings.snapshot_keep_count} pro VM"),
                **({"lauf": run.id} if run else {})})
            done.append(name)
    finally:
        db.commit()
    return done


def cleanup(db: Session, proxmox_factory=None) -> list[str]:
    """Täglicher Durchgang über alle VMs, holt nach, was am Ende eines Patchlaufs nicht geklappt hat."""
    by_vmid: dict[int, System] = {}
    for s in db.execute(select(System).where(System.proxmox_vmid.is_not(None))).scalars():
        by_vmid.setdefault(s.proxmox_vmid, s)
    for run in db.execute(select(PatchRun).where(PatchRun.snapshot_name != "", PatchRun.snapshot_vmid.is_not(None),
                                                 PatchRun.snapshot_deleted_at.is_(None))).scalars():
        by_vmid.setdefault(run.snapshot_vmid, run.system)
    if not by_vmid:
        return []
    px = (proxmox_factory or proxmox.Proxmox)()
    done = []
    try:
        for vmid, system in by_vmid.items():
            if _run_active_on_vm(db, vmid):
                continue
            try:
                done += prune_vm(db, px, vmid, system)
            except Exception:  # noqa: BLE001
                db.rollback()
                log.exception("Snapshots von VM %s konnten nicht aufgeräumt werden", vmid)
    finally:
        px.close()
    return done
