"""Scan-Lauf: Systeme scannen, CVEs zuordnen, anreichern, priorisieren, mit Vortag vergleichen."""
from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..config import settings
from ..models import DailyStat, Finding, PendingUpdate, ScanRun, System, Vulnerability
from ..priority import base_priority, due_date, system_priority
from . import debver
from .enrich import enrich_vulnerabilities, http_client, osv_details, osv_querybatch
from .history import host_tzinfo, diff_rpm, load_snapshot, parse_apt_history, rpm_snapshot, store_history
from .linux import HostKeyMismatch, ScanError, ScanResult, scan_host

log = logging.getLogger(__name__)


@dataclass
class Candidate:
    cve_id: str
    package: str
    installed_version: str
    fixed_version: str
    advisory: str
    vendor_severity: str = ""
    vector: str = ""
    score: float | None = None
    summary: str = ""


def now() -> datetime:
    return datetime.now(timezone.utc)


# ---------- CVE-Kandidaten aus dem Scan-Ergebnis ableiten ----------

def candidates_debian(db: Session, result: ScanResult, osv_client) -> list[Candidate]:
    eco = result.osv_ecosystem
    if not eco or not result.updates:
        return []
    # pro Quellpaket genügt eine Abfrage
    by_src: dict[str, tuple[str, str]] = {}
    for u in result.updates:
        src = u.source_package or u.package
        if src not in by_src:
            by_src[src] = (u.installed_version, u.available_version)
    srcs = list(by_src)
    queries = [{"package": {"name": s, "ecosystem": eco}, "version": by_src[s][0]} for s in srcs]
    hits = osv_querybatch(osv_client, queries)
    refs = {v["id"]: v.get("modified", "") for lst in hits for v in lst}
    details = osv_details(db, refs)
    out: list[Candidate] = []
    for src, vulns in zip(srcs, hits):
        installed, available = by_src[src]
        for v in vulns:
            d = details.get(v["id"])
            if not d:
                continue
            fixed = d["fixed"].get(eco, {}).get(src)
            # Nur CVEs, die das verfügbare Update tatsächlich behebt
            if not fixed or debver.compare(fixed, available) > 0 or debver.compare(fixed, installed) <= 0:
                continue
            for cve in d["cves"]:
                out.append(Candidate(cve, src, installed, fixed, d["id"], d.get("vendor_severity", ""),
                                     d.get("vector", ""), d.get("score"), d.get("summary", "")))
    return out


def candidates_rhel(result: ScanResult) -> list[Candidate]:
    out = []
    for vc in result.vendor_cves:
        inst = result.installed.get(vc.package, ("", ""))[1]
        out.append(Candidate(vc.cve_id, vc.package, inst, vc.fixed_version, vc.advisory, vc.severity))
    return out


# ---------- Persistenz ----------

def store_updates(db: Session, system: System, result: ScanResult) -> None:
    existing = {(u.package, u.available_version): u for u in system.updates}
    seen = set()
    for u in result.updates:
        key = (u.package, u.available_version)
        seen.add(key)
        row = existing.get(key)
        if row is None:
            row = PendingUpdate(system=system, package=u.package, available_version=u.available_version, first_seen=now())
            db.add(row)
        row.installed_version = u.installed_version
        row.source_package = u.source_package
        row.is_security = u.is_security
        row.origin = u.origin[:255]
        row.last_seen = now()
    for key, row in existing.items():
        if key not in seen:
            db.delete(row)


def record_history(db: Session, system: System, result: ScanResult) -> int:
    """Übernimmt durchgeführte Paketänderungen in die Patch-Historie und merkt sich den Paketstand."""
    scan_time = now()
    if result.family == "debian":
        changes = parse_apt_history(result.apt_history, host_tzinfo(result.host_tz, ZoneInfo(settings.timezone)))
        snap = {p: [v] for p, (_, v) in result.installed.items()}
    elif result.family == "rhel":
        old = load_snapshot(system)
        changes = diff_rpm(old, result.rpm_packages, scan_time) if old is not None else []
        snap = rpm_snapshot(result.rpm_packages)
    else:
        return 0
    source_of = {p: src for p, (src, _) in result.installed.items()}
    n = store_history(db, system, changes, source_of)
    if snap:
        system.installed_snapshot = json.dumps(snap, separators=(",", ":"), sort_keys=True)
    return n


def upsert_vulnerability(db: Session, c: Candidate) -> Vulnerability:
    v = db.get(Vulnerability, c.cve_id)
    if v is None:
        v = Vulnerability(cve_id=c.cve_id)
        db.add(v)
    if c.score is not None and (v.cvss_score is None or v.cvss_source.startswith("OSV")):
        v.cvss_score, v.cvss_vector, v.cvss_source = c.score, c.vector, "OSV/Advisory"
    if c.vendor_severity:
        v.vendor_severity = c.vendor_severity[:30]
    if c.summary and not v.summary:
        v.summary = c.summary
    return v


def reconcile_findings(db: Session, system: System, cands: list[Candidate]) -> tuple[int, int]:
    """Gleicht offene Findings mit dem aktuellen Scan ab. Rückgabe: (neu, behoben)."""
    new_count = resolved_count = 0
    current = {}
    for c in cands:
        current.setdefault((c.cve_id, c.package), c)
    existing = {(f.cve_id, f.package): f for f in
                db.execute(select(Finding).where(Finding.system_id == system.id)).scalars()}
    for key, c in current.items():
        upsert_vulnerability(db, c)
        f = existing.get(key)
        if f is None:
            f = Finding(system_id=system.id, cve_id=c.cve_id, package=c.package, first_seen=now())
            db.add(f)
            new_count += 1
        elif f.resolved_at is not None:
            f.resolved_at = None
            f.first_seen = now()
            f.kev_alert_sent = False
            new_count += 1
        f.installed_version = c.installed_version[:255]
        f.fixed_version = c.fixed_version[:255]
        f.advisory = c.advisory[:120]
        f.last_seen = now()
    for key, f in existing.items():
        if key not in current and f.resolved_at is None:
            f.resolved_at = now()
            resolved_count += 1
    db.flush()
    return new_count, resolved_count


def reprioritize(db: Session, system_ids: list[int] | None = None) -> None:
    q = select(Finding).where(Finding.resolved_at.is_(None))
    if system_ids is not None:
        q = q.where(Finding.system_id.in_(system_ids))
    for f in db.execute(q).scalars():
        v, s = f.vulnerability, f.system
        base = base_priority(v.cvss_score, v.epss, v.kev, v.vendor_severity)
        f.priority = system_priority(base, s.internet_exposed, s.protection_need)
        first = f.first_seen if f.first_seen.tzinfo else f.first_seen.replace(tzinfo=timezone.utc)
        f.due_at = due_date(f.priority, first)
    db.flush()


def snapshot_stats(db: Session) -> None:
    today = datetime.now().date()
    counts = dict(db.execute(select(Finding.priority, func.count()).where(Finding.resolved_at.is_(None))
                             .group_by(Finding.priority)).all())
    row = db.get(DailyStat, today) or DailyStat(day=today)
    row.kritisch, row.hoch = counts.get("kritisch", 0), counts.get("hoch", 0)
    row.mittel, row.niedrig = counts.get("mittel", 0), counts.get("niedrig", 0)
    db.merge(row)
    db.flush()


# ---------- Ablauf ----------

async def _scan_all(systems: list[dict]) -> dict[int, ScanResult | Exception]:
    sem = asyncio.Semaphore(4)
    out: dict[int, ScanResult | Exception] = {}

    async def one(s: dict):
        async with sem:
            try:
                out[s["id"]] = await asyncio.wait_for(scan_host(
                    s["address"], s["port"], settings.scan_ssh_user, settings.scan_ssh_key_path,
                    expected_fingerprint=s["fp"], use_sudo=settings.scan_use_sudo,
                    refresh_index=settings.scan_refresh_package_index, timeout=settings.scan_timeout_seconds,
                    full_history=s.get("full_history", False),
                ), timeout=settings.scan_timeout_seconds + 60)
            except Exception as exc:  # noqa: BLE001
                out[s["id"]] = exc
    await asyncio.gather(*(one(s) for s in systems))
    return out


def run_scan(db: Session, trigger: str = "zeitplan", system_ids: list[int] | None = None, actor: str = "system",
             scan_fn=None) -> ScanRun:
    """Führt einen Scan-Lauf aus. scan_fn ist für Tests austauschbar."""
    run = ScanRun(trigger=trigger, started_at=now(), status="laeuft")
    db.add(run)
    db.commit()
    log_lines: list[str] = []

    q = select(System).where(System.scan_enabled.is_(True), System.os_family == "linux")
    if system_ids:
        q = q.where(System.id.in_(system_ids))
    systems = list(db.execute(q).scalars())
    targets = [{"id": s.id, "address": s.address, "port": s.ssh_port, "fp": s.ssh_host_key_fingerprint,
                "full_history": not s.installed_snapshot} for s in systems]
    results = (scan_fn or (lambda t: asyncio.run(_scan_all(t))))(targets)

    all_cves: set[str] = set()
    ok_ids: list[int] = []
    with http_client() as osv_client:
        for s in systems:
            res = results.get(s.id)
            s.last_scan_at = now()
            if isinstance(res, Exception) or res is None:
                s.last_scan_status = "fehler"
                s.last_scan_error = str(res)[:2000]
                run.systems_failed += 1
                log_lines.append(f"{s.name}: FEHLER {res}")
                if isinstance(res, HostKeyMismatch):
                    audit.log_event(db, "hostkey.mismatch", system=s, details={"fehler": str(res)}, commit=False)
                audit.log_event(db, "scan.system", system=s, details={"status": "fehler", "fehler": str(res)[:500],
                                                                     "ausgeloest_von": actor}, commit=False)
                continue
            try:
                if not s.ssh_host_key_fingerprint:
                    s.ssh_host_key_fingerprint = res.host_key_fingerprint
                s.os_name, s.os_id, s.os_version = res.os_name, res.os_id, res.os_version
                s.kernel, s.reboot_required = res.kernel, res.reboot_required
                store_updates(db, s, res)
                try:
                    hist_new = record_history(db, s, res)
                except Exception as exc:  # noqa: BLE001 - Historie darf den Scan nicht blockieren
                    log.exception("Patch-Historie für %s fehlgeschlagen", s.name)
                    res.warnings.append(f"Patch-Historie konnte nicht ausgewertet werden: {exc}")
                    hist_new = 0
                try:
                    cands = candidates_debian(db, res, osv_client) if res.family == "debian" else candidates_rhel(res)
                except Exception as exc:  # noqa: BLE001
                    # Updates sind erfasst, aber ohne CVE-Zuordnung. Findings bleiben unverändert,
                    # damit nichts fälschlich als behoben gilt.
                    db.commit()
                    raise RuntimeError(f"{len(res.updates)} Updates erfasst, aber CVE-Zuordnung über OSV.dev "
                                       f"fehlgeschlagen (Internetzugang zu api.osv.dev prüfen): {exc}") from exc
                new, resolved = reconcile_findings(db, s, cands)
                run.findings_new += new
                run.findings_resolved += resolved
                all_cves.update(c.cve_id for c in cands)
                s.last_scan_status = "ok"
                s.last_scan_error = "\n".join(res.warnings)
                run.systems_ok += 1
                ok_ids.append(s.id)
                log_lines.append(f"{s.name}: {len(res.updates)} Updates, {len({c.cve_id for c in cands})} CVEs, "
                                 f"{new} neu, {resolved} behoben" + (" | " + "; ".join(res.warnings) if res.warnings else ""))
                audit.log_event(db, "scan.system", system=s, commit=False, details={
                    "status": "ok", "updates": len(res.updates), "cves": len({c.cve_id for c in cands}),
                    "neu": new, "behoben": resolved, "neustart_noetig": res.reboot_required, "ausgeloest_von": actor,
                    "historie_neu": hist_new})
            except Exception as exc:  # noqa: BLE001
                log.exception("Auswertung für %s fehlgeschlagen", s.name)
                s.last_scan_status = "fehler"
                s.last_scan_error = str(exc)[:2000]
                run.systems_failed += 1
                log_lines.append(f"{s.name}: FEHLER {exc}")
                audit.log_event(db, "scan.system", system=s, commit=False, details={
                    "status": "fehler", "fehler": str(exc)[:500], "ausgeloest_von": actor})
            db.commit()

    try:
        enrich_vulnerabilities(db, sorted(all_cves), log_lines)
        db.commit()
    except Exception as exc:  # noqa: BLE001
        log.exception("Anreicherung fehlgeschlagen")
        log_lines.append(f"WARNUNG: Anreicherung fehlgeschlagen: {exc}")
        db.rollback()

    reprioritize(db, ok_ids)
    # Neue KEV-Findings dieses Laufs stehen im Tagesbericht, keine zusätzliche Sofortmeldung
    if ok_ids:
        for f in db.execute(select(Finding).join(Vulnerability).where(
                Finding.system_id.in_(ok_ids), Finding.resolved_at.is_(None), Vulnerability.kev.is_(True))).scalars():
            f.kev_alert_sent = True
    snapshot_stats(db)
    run.finished_at = now()
    run.status = "ok" if run.systems_failed == 0 else ("teilweise" if run.systems_ok else "fehler")
    run.log = "\n".join(log_lines)
    audit.log_event(db, "scan.run", commit=False, details={
        "lauf": run.id, "ausloeser": trigger, "von": actor, "ok": run.systems_ok, "fehler": run.systems_failed,
        "neu": run.findings_new, "behoben": run.findings_resolved})
    db.commit()
    return run
