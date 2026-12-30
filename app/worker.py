"""Hintergrund-Worker: Zeitplan (täglicher Scan, KEV-Prüfung) und Auftragswarteschlange.

Start:  python -m app.worker
Einmalig: python -m app.worker scan | report | kev
"""
from __future__ import annotations

import logging
import sys
import traceback
from datetime import datetime, timezone

from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger
from sqlalchemy import select

from . import audit
from .config import settings
from .db import SessionLocal
from .mailer import build_daily_report, build_kev_alert, send_mail
from .models import Finding, Job, System, Vulnerability
from .patching import service as patching, snapshots
from .scanner.enrich import apply_kev, fetch_kev, http_client
from .scanner.runner import reprioritize, run_scan

log = logging.getLogger("worker")


def now() -> datetime:
    return datetime.now(timezone.utc)


def daily_scan_and_report(trigger: str = "zeitplan", actor: str = "system") -> str:
    db = SessionLocal()
    try:
        run = run_scan(db, trigger=trigger, actor=actor)
        subject, html, has = build_daily_report(db, run)
        if has or not settings.mail_only_if_findings:
            send_mail(subject, html)
            audit.log_event(db, "mail.report", details={"betreff": subject, "empfaenger": settings.mail_to,
                                                         "modus": settings.mail_mode})
        return f"Lauf {run.id}: {run.status}, {run.systems_ok} ok, {run.systems_failed} Fehler. Mail: {subject}"
    finally:
        db.close()


def kev_check() -> str:
    """Stündlich: KEV-Katalog neu laden; neue KEV-Treffer auf vorhandenen Systemen sofort melden."""
    db = SessionLocal()
    try:
        with http_client() as c:
            kev = fetch_kev(c)
        apply_kev(db, kev)
        reprioritize(db)
        rows = db.execute(select(Finding, Vulnerability, System).join(Vulnerability).join(System).where(
            Finding.resolved_at.is_(None), Vulnerability.kev.is_(True), Finding.kev_alert_sent.is_(False))).all()
        if rows:
            subject, html = build_kev_alert(rows)
            send_mail(subject, html)
            for f, _, _ in rows:
                f.kev_alert_sent = True
            audit.log_event(db, "mail.kev", commit=False, details={
                "betreff": subject, "cves": sorted({r[1].cve_id for r in rows}),
                "systeme": sorted({r[2].name for r in rows})})
        db.commit()
        return f"KEV geprüft, {len(rows)} neue Treffer"
    finally:
        db.close()


def process_jobs() -> None:
    """Holt wartende Aufträge ab (Scan auf Knopfdruck; später Patch-Aufträge)."""
    db = SessionLocal()
    try:
        q = select(Job).where(Job.status == "wartend").order_by(Job.id).limit(1)
        if db.bind.dialect.name == "postgresql":
            q = q.with_for_update(skip_locked=True)
        job = db.execute(q).scalar()
        if not job:
            return
        job.status, job.started_at = "laeuft", now()
        db.commit()
        try:
            if job.kind == "scan_system":
                run = run_scan(db, trigger="manuell", system_ids=[job.system_id], actor=job.requested_by)
                job.output = f"Lauf {run.id}: {run.status}\n{run.log}"
            elif job.kind == "scan_all":
                job.output = daily_scan_and_report(trigger="manuell", actor=job.requested_by)
            elif job.kind == "kev_check":
                job.output = kev_check()
            elif job.kind == "send_report":
                subject, html, _ = build_daily_report(db)
                send_mail(subject, html)
                audit.log_event(db, "mail.report", actor=job.requested_by, commit=False,
                                details={"betreff": subject, "manuell": True})
                job.output = f"Gesendet: {subject}"
            elif job.kind == snapshots.JOB_KIND:
                job.output = snapshots.run_delete_job(db, job)
            else:
                raise ValueError(f"Unbekannter Auftrag {job.kind}")
            job.status = "fertig"
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            job = db.get(Job, job.id)
            job.status = "fehler"
            job.output = f"{exc}\n{traceback.format_exc()[-2000:]}"
            log.exception("Auftrag %s fehlgeschlagen", job.id)
        job.finished_at = now()
        db.commit()
    finally:
        db.close()


def process_patch_runs() -> None:
    """Führt wartende Patchläufe nacheinander aus (immer nur einer gleichzeitig)."""
    db = SessionLocal()
    try:
        run = patching.next_waiting(db)
        if run:
            patching.execute_run(db, run)
    except Exception:  # noqa: BLE001
        log.exception("Patchlauf-Verarbeitung fehlgeschlagen")
    finally:
        db.close()


def patch_planning() -> str:
    db = SessionLocal()
    try:
        created = patching.schedule_auto(db)
        announced = patching.announce(db)
        return f"Patchplanung: {len(created)} Läufe eingeplant, {announced} Ankündigungen"
    finally:
        db.close()


def snapshot_cleanup() -> str:
    from .patching import proxmox
    if not proxmox.configured():
        return "Snapshot-Aufräumen übersprungen (Proxmox nicht konfiguriert)"
    db = SessionLocal()
    try:
        return f"Snapshots gelöscht: {', '.join(snapshots.cleanup(db)) or 'keine'}"
    finally:
        db.close()


def _safe(fn):
    def wrapper():
        try:
            log.info(fn())
        except Exception:  # noqa: BLE001
            log.exception("%s fehlgeschlagen", fn.__name__)
    wrapper.__name__ = fn.__name__
    return wrapper


def main(argv: list[str]) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("apscheduler").setLevel(logging.WARNING)
    if len(argv) > 1:
        cmd = argv[1]
        if cmd == "scan":
            print(daily_scan_and_report(trigger="cli"))
        elif cmd == "kev":
            print(kev_check())
        elif cmd == "report":
            db = SessionLocal()
            subject, html, _ = build_daily_report(db)
            send_mail(subject, html)
            print("Gesendet:", subject)
        else:
            print(__doc__)
        return
    sched = BlockingScheduler(timezone=settings.timezone)
    sched.add_job(_safe(daily_scan_and_report), CronTrigger.from_crontab(settings.scan_cron, timezone=settings.timezone),
                  id="daily_scan", max_instances=1, coalesce=True, misfire_grace_time=3600)
    sched.add_job(_safe(kev_check), CronTrigger.from_crontab(settings.kev_check_cron, timezone=settings.timezone),
                  id="kev_check", max_instances=1, coalesce=True)
    sched.add_job(process_jobs, "interval", seconds=5, id="jobs", max_instances=1, coalesce=True)
    db = SessionLocal()
    try:
        n = patching.recover_stale(db)
        if n:
            log.warning("%s unterbrochene Patchläufe als abgebrochen markiert", n)
    finally:
        db.close()
    sched.add_job(process_patch_runs, "interval", seconds=10, id="patch_runs", max_instances=1, coalesce=True)
    sched.add_job(_safe(patch_planning), "interval", minutes=5, id="patch_planning", max_instances=1, coalesce=True)
    sched.add_job(_safe(snapshot_cleanup), CronTrigger.from_crontab("30 6 * * *", timezone=settings.timezone),
                  id="snapshot_cleanup", max_instances=1, coalesce=True)
    log.info("Worker gestartet. Scan: '%s', KEV-Prüfung: '%s' (%s)", settings.scan_cron, settings.kev_check_cron,
             settings.timezone)
    sched.start()


if __name__ == "__main__":
    main(sys.argv)
