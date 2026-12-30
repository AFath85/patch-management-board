"""Patchläufe: Planung (Wartungsfenster), Ausführung (Snapshot, Ansible, Nachscan), Nachweis und Aufräumen."""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import audit
from ..config import settings
from ..maintenance import occurrences
from ..models import ChangeFreeze, PatchHistoryEntry, PatchRun, PendingUpdate, System, SystemGroup
from . import ansible_config, proxmox, snapshots
from .progress import RunProgress
from .secrets import unseal_vm_password
from .executor import ExecResult, PatchError, pinned_known_hosts, run_playbook

log = logging.getLogger(__name__)

ACTIVE_STATES = ("wartend", "laeuft")
BLOCKING_HOOKS: dict[str, str] = {}
UNSUPPORTED_HOOKS = {"nextcloud_app": "Nextcloud-Anwendung aktualisieren"}
# Zusatzschritte, die das Playbook selbst ausführt
PLAYBOOK_HOOKS = ("firewall_open", "vmware_suspend")


def now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def hooks_of(system: System) -> list[str]:
    return [h for h in (system.patch_hooks or "").split(",") if h]


def manual_blocker(system: System) -> str | None:
    """Grund, warum dieses System (noch) nicht über das Portal gepatcht werden kann, sonst None."""
    if not settings.patch_enabled:
        return "Patchen ist in der Konfiguration abgeschaltet (PATCH_ENABLED=false)."
    if system.os_family != "linux":
        return "Nur Linux-Systeme können bisher gepatcht werden."
    if not system.ssh_host_key_fingerprint:
        return "Noch kein erfolgreicher Scan (SSH-Hostschlüssel unbekannt)."
    blocking = [BLOCKING_HOOKS[h] for h in hooks_of(system) if h in BLOCKING_HOOKS]
    if blocking:
        return f"Zusatzschritt „{', '.join(blocking)}“ ist noch nicht umgesetzt. Bitte weiter von Hand patchen."
    if system.snapshot_before and not proxmox.configured():
        return "Snapshot vorher ist gewünscht, aber die Proxmox-API ist nicht konfiguriert."
    return None


def auto_blocker(system: System) -> str | None:
    """Grund, warum dieses System nicht automatisch gepatcht wird, sonst None."""
    if not settings.patch_auto_enabled:
        return "Automatik ist in der Konfiguration abgeschaltet (PATCH_AUTO_ENABLED=false)."
    if system.patch_class != "unkritisch":
        return {"kritisch": "Kritische Systeme werden nur nach Freigabe gepatcht.",
                "manuell": "Patch-Klasse „manuell“: keine Automatik."}.get(system.patch_class, "Keine Automatik.")
    if system.approval_required:
        return "„Freigabe vor jedem Lauf nötig“ ist angehakt."
    if not system.maintenance_window or not system.maintenance_window.active:
        return "Kein aktives Wartungsfenster zugewiesen."
    return manual_blocker(system)


def relevant_updates(db: Session, system: System, scope: str) -> list[PendingUpdate]:
    q = select(PendingUpdate).where(PendingUpdate.system_id == system.id)
    ups = list(db.execute(q).scalars())
    return ups if scope == "alle" else [u for u in ups if u.is_security]


def _has_active_run(db: Session, system_id: int) -> bool:
    return db.execute(select(PatchRun.id).where(PatchRun.system_id == system_id,
                                                PatchRun.status.in_(ACTIVE_STATES)).limit(1)).first() is not None


def queue_manual(db: Session, system: System, actor: str, reason: str, actor_kw: dict | None = None,
                 group: SystemGroup | None = None) -> PatchRun:
    blocker = manual_blocker(system)
    if blocker:
        raise PatchError(blocker)
    if _has_active_run(db, system.id):
        raise PatchError("Für dieses System läuft oder wartet bereits ein Patchlauf.")
    if not reason.strip():
        raise PatchError("Bitte eine Begründung angeben (wird im Audit-Log festgehalten).")
    run = PatchRun(system_id=system.id, group_id=group.id if group else None, trigger="manuell", requested_by=actor, reason=reason.strip()[:2000],
                   scope=system.patch_scope, reboot_policy=system.reboot_policy, status="wartend")
    db.add(run)
    db.flush()
    audit.log_event(db, "patch.queue", system=system, details={
        "lauf": run.id, "ausloeser": "manuell", "begruendung": run.reason, "umfang": run.scope,
        "neustart": run.reboot_policy, "klasse": system.patch_class,
        **({"gruppe": group.name} if group else {})}, **(actor_kw or {"actor": actor}))
    return run


def group_member_blocker(db: Session, system: System) -> str | None:
    """Grund, warum dieses Mitglied bei einem Gruppenlauf jetzt übersprungen würde, sonst None."""
    if _has_active_run(db, system.id):
        return "Es läuft oder wartet bereits ein Patchlauf."
    return manual_blocker(system)


def queue_group(db: Session, group: SystemGroup, actor: str, reason: str,
                actor_kw: dict | None = None) -> tuple[list[PatchRun], list[tuple[System, str]]]:
    """Plant für jedes patchbare Mitglied einen Lauf ein. Rückgabe: (Läufe, übersprungene Systeme mit Grund)."""
    if not reason.strip():
        raise PatchError("Bitte eine Begründung angeben (wird im Audit-Log festgehalten).")
    runs, skipped = [], []
    for s in list(group.systems):
        blocker = group_member_blocker(db, s)
        if blocker:
            skipped.append((s, blocker))
        else:
            runs.append(queue_manual(db, s, actor, reason, actor_kw, group=group))
    if not runs:
        raise PatchError("Kein System der Gruppe kann gepatcht werden. "
                         + " ".join(f"{s.name}: {why}" for s, why in skipped))
    return runs, skipped


def _freezes(db: Session) -> list[ChangeFreeze]:
    return list(db.execute(select(ChangeFreeze)).scalars())


def schedule_auto(db: Session, at: datetime | None = None) -> list[PatchRun]:
    """Legt Läufe für unkritische Systeme an, deren Wartungsfenster gerade offen ist."""
    at = at or now()
    tz = ZoneInfo(settings.timezone)
    freezes = _freezes(db)
    created = []
    for s in db.execute(select(System).where(System.patch_class == "unkritisch")).scalars():
        if auto_blocker(s):
            continue
        occ = occurrences(s.maintenance_window, at, tz, freezes, limit=1)
        if not occ:
            continue
        start, end = occ[0]
        if not (start <= at and end - at >= timedelta(minutes=settings.patch_min_window_minutes)):
            continue
        # pro Fenster höchstens ein automatischer Lauf
        exists = db.execute(select(PatchRun.id).where(
            PatchRun.system_id == s.id, PatchRun.trigger == "automatisch", PatchRun.window_start == start)).first()
        if exists or _has_active_run(db, s.id):
            continue
        if not relevant_updates(db, s, s.patch_scope):
            continue
        run = PatchRun(system_id=s.id, group_id=s.group_id, trigger="automatisch", requested_by="system", scope=s.patch_scope,
                       reboot_policy=s.reboot_policy, status="wartend", window_start=start,
                       not_after=end - timedelta(minutes=settings.patch_min_window_minutes))
        db.add(run)
        db.flush()
        audit.log_event(db, "patch.queue", system=s, commit=False, details={
            "lauf": run.id, "ausloeser": "automatisch", "fenster": s.maintenance_window.name,
            "fenster_beginn": start.isoformat(), "umfang": run.scope, "neustart": run.reboot_policy,
            **({"gruppe": s.group.name} if s.group else {})})
        created.append(run)
    db.commit()
    return created


def announce(db: Session, at: datetime | None = None, send=None) -> int:
    """Kündigt automatische Läufe per Mail an die eingetragenen Adressen an (Vorlauf je System)."""
    from ..mailer import build_patch_announcement, send_mail
    send = send or send_mail
    at = at or now()
    tz = ZoneInfo(settings.timezone)
    freezes = _freezes(db)
    n = 0
    for s in db.execute(select(System).where(System.patch_class == "unkritisch", System.notify_emails != "")).scalars():
        if auto_blocker(s) or not relevant_updates(db, s, s.patch_scope):
            continue
        occ = occurrences(s.maintenance_window, at, tz, freezes, limit=1)
        if not occ:
            continue
        start, end = occ[0]
        if start <= at or start - at > timedelta(hours=s.notify_lead_hours):
            continue
        if _aware(s.announced_window_start) == start:
            continue
        to = [e.strip() for e in s.notify_emails.split(",") if e.strip()]
        subject, html = build_patch_announcement(s, start, end, relevant_updates(db, s, s.patch_scope))
        send(subject, html, to)
        s.announced_window_start = start
        audit.log_event(db, "patch.announce", system=s, commit=False, details={
            "fenster_beginn": start.isoformat(), "empfaenger": to})
        n += 1
    db.commit()
    return n


# ---------- Ausführung ----------

def _finish(db: Session, run: PatchRun, status: str, summary: str, log_lines: list[str]) -> None:
    run.status = status
    run.summary = summary[:4000]
    run.log = "\n".join(log_lines)
    run.log_sha256 = hashlib.sha256(run.log.encode()).hexdigest()
    run.finished_at = now()
    # Direkt per SQL, weil der Live-Stand an der Session vorbei geschrieben sein kann
    db.execute(update(PatchRun).where(PatchRun.id == run.id).values(
        step="", step_detail="", step_done=0, step_total=0, step_started_at=None))
    db.commit()


def _from_portal(e: PatchHistoryEntry) -> bool:
    """apt-Einträge nennen den auslösenden Benutzer; nur die des Patch-Kontos gehören zum Lauf."""
    if e.source == "apt":
        return e.requested_by.split(" ")[0] == settings.patch_ssh_user
    return True


def execute_run(db: Session, run: PatchRun, executor=None, host_key_fn=None, proxmox_factory=None,
                scan_fn=None, mail_fn=None) -> PatchRun:
    """Führt einen wartenden Lauf aus. Alle Abhängigkeiten sind für Tests austauschbar."""
    from ..mailer import build_patch_result, send_mail
    from ..scanner.runner import run_scan

    s = run.system
    lines: list[str] = []
    progress = RunProgress(db, run.id, lines)

    def note(msg: str, step: str = "") -> None:
        lines.append(f"[{datetime.now(ZoneInfo(settings.timezone)).strftime('%d.%m.%Y %H:%M:%S')}] {msg}")
        if step:
            progress.step(step)

    if run.not_after and now() > _aware(run.not_after):
        note("Wartungsfenster ist zu weit fortgeschritten. Lauf nicht gestartet.")
        _finish(db, run, "abgebrochen", "Wartungsfenster verpasst, nichts geändert.", lines)
        audit.log_event(db, "patch.finish", system=s, details={"lauf": run.id, "status": run.status})
        return run

    run.status, run.started_at = "laeuft", now()
    db.commit()
    audit.log_event(db, "patch.start", system=s, details={"lauf": run.id, "ausloeser": run.trigger})
    note(f"Patchlauf {run.id} auf {s.name} ({s.address}), Umfang: {run.scope}, Neustart: {run.reboot_policy}",
         step="Verbindung zum System prüfen")

    status, summary = "fehler", ""
    ansible_started = False
    try:
        blocker = manual_blocker(s)
        if blocker:
            raise PatchError(blocker)
        skipped_hooks = [UNSUPPORTED_HOOKS[h] for h in hooks_of(s) if h in UNSUPPORTED_HOOKS]
        if skipped_hooks:
            note("Hinweis: Zusatzschritt noch nicht automatisiert, wird übersprungen: " + ", ".join(skipped_hooks)
                 + ". Es wird nur das Betriebssystem gepatcht.")

        known_hosts = (host_key_fn or pinned_known_hosts)(s.address, s.ssh_port, s.ssh_host_key_fingerprint)
        note("SSH-Hostschlüssel geprüft.")

        if s.snapshot_before:
            px = (proxmox_factory or proxmox.Proxmox)()
            try:
                name = proxmox.snapshot_name(run.id, now())
                note(f"Lege Proxmox-Snapshot {name} von VM {s.proxmox_vmid} an …", step="Proxmox-Snapshot anlegen")
                node = px.create_snapshot(s.proxmox_vmid, name, f"Vor Patchlauf {run.id} ({s.name})")
                run.snapshot_name, run.snapshot_node, run.snapshot_vmid = name, node, s.proxmox_vmid
                db.commit()
                note(f"Snapshot angelegt auf Knoten {node}.")
                audit.log_event(db, "snapshot.create", system=s, details={
                    "lauf": run.id, "snapshot": name, "vmid": s.proxmox_vmid, "knoten": node})
            finally:
                px.close()

        sec_pkgs = sorted({u.package for u in relevant_updates(db, s, "sicherheit")}) if run.scope == "sicherheit" else []
        hooks = [h for h in hooks_of(s) if h in PLAYBOOK_HOOKS]
        cfg = ansible_config.effective(db, run.trigger)
        run.playbook_sha256, run.config_version_id = cfg.sha256, cfg.version.id if cfg.version else None
        db.commit()
        source = f"Version {cfg.version.id}" if cfg.version and cfg.version.playbook else "ausgelieferte Fassung"
        note(f"Playbook: {source} (SHA-256 {cfg.sha256[:12]}).")
        newest = ansible_config.latest(db)
        if newest and newest.playbook_sha256 != cfg.sha256 and newest.playbook:
            note(f"Hinweis: Das Playbook aus Version {newest.id} ist noch nicht erprobt. Automatische Läufe nutzen es erst, "
                 "wenn ein von Hand gestarteter Lauf damit erfolgreich war.")
        extravars = {"pp_scope": run.scope, "pp_reboot_policy": run.reboot_policy,
                     "pp_security_packages": sec_pkgs, "pp_min_free_mb": cfg.values["min_free_mb"],
                     "pp_hooks": hooks, "pp_fw_failsafe_seconds": cfg.values["timeout_seconds"] + 600,
                     "pp_suspend_budget_seconds": cfg.values["suspend_budget_seconds"],
                     "pp_suspend_vm_timeout": cfg.values["suspend_vm_timeout"],
                     "pp_distro_source_pattern": cfg.values["distro_source_pattern"]}
        if "vmware_suspend" in hooks:
            # Klartext nur hier im Speicher und als no_log-Variable im Playbook; nie im Protokoll
            extravars["pp_vm_password"] = unseal_vm_password(s.id, s.vm_password_sealed)
            if not extravars["pp_vm_password"]:
                note("Hinweis: Kein VM-Passwort hinterlegt. Verschlüsselte VMs können nicht suspendiert werden.")
        if hooks:
            note("Zusatzschritte: " + ", ".join(hooks))
        progress.update_count = len(relevant_updates(db, s, run.scope))
        note("Starte Ansible …", step="Ansible starten")
        ansible_started = True
        res: ExecResult = (executor(s.address, s.ssh_port, known_hosts, extravars) if executor else
                           run_playbook(s.address, s.ssh_port, known_hosts, extravars, on_event=progress.on_event,
                                        playbook=cfg.playbook, timeout=cfg.values["timeout_seconds"]))
        progress.live = []
        lines.append(res.log)
        st = res.stats or {}
        run.rebooted = str(st.get("pp_rebooted", "")).lower() == "true"
        need = str(st.get("pp_reboot_needed", "")).lower() == "true"
        run.reboot_pending = need and not run.rebooted
        new_failed = st.get("pp_new_failed_units") or []
        source_errors = st.get("pp_source_errors") or []
        vms = st.get("pp_vms_suspended") or []
        hook_parts = []
        if "vmware_suspend" in hooks:
            hook_parts.append(f"{len(vms)} VM(s) suspendiert" + (": " + ", ".join(map(str, vms)) if vms else "")
                              + (". Die VMs werden nicht automatisch fortgesetzt, die Nutzer starten sie selbst."
                                 if vms else "."))
            if str(st.get("pp_vm_modules_rebuilt", "")).lower() == "true":
                hook_parts.append("VMware-Kernelmodule neu gebaut (vmware-modconfig).")
        fw_closed = str(st.get("pp_fw_closed", "")).lower() == "true"
        if "firewall_open" in hooks or "vmware_suspend" in hooks:
            if fw_closed:
                hook_parts.append("Firewall-Regeln des Portals wieder entfernt.")
            else:
                hook_parts.append("ACHTUNG: Firewall-Regeln des Portals konnten nicht bestätigt entfernt werden. "
                                  "Bitte prüfen (iptables -S | grep patchportal). Spätestens der Neustart oder "
                                  "der Sicherheits-Timer entfernt sie.")
        if not res.ok:
            if hook_parts:
                raise PatchError((res.error or "Ansible-Lauf fehlgeschlagen").rstrip(".") + ". " + " ".join(hook_parts))
            raise PatchError(res.error or "Ansible-Lauf fehlgeschlagen.")
        status = "warnung" if (new_failed or source_errors or run.reboot_pending or (hooks and not fw_closed)) else "ok"
        parts = ["Updates eingespielt." if str(st.get("pp_changed", "")).lower() == "true" else "Keine Änderungen nötig."]
        if run.rebooted:
            parts.append("System wurde neu gestartet.")
        elif run.reboot_pending:
            parts.append("Neustart nötig, laut Einstellung nicht automatisch durchgeführt.")
        if new_failed:
            parts.append("Neu fehlgeschlagene Dienste: " + ", ".join(map(str, new_failed)))
        if source_errors:
            unreachable = [str(e)[4:].split(" ", 1)[1] if " " in str(e) else str(e)
                           for e in source_errors if str(e).startswith("Err:")]
            parts.append("WARNUNG: Fremdquellen nicht erreichbar, ihre Pakete wurden nicht aktualisiert: "
                         + " | ".join((unreachable or list(map(str, source_errors)))[:5]))
        parts += hook_parts
        if skipped_hooks:
            parts.append("Nicht automatisiert: " + ", ".join(skipped_hooks) + ".")
        summary = " ".join(parts)
    except Exception as exc:  # noqa: BLE001
        log.exception("Patchlauf %s fehlgeschlagen", run.id)
        note(f"FEHLER: {exc}")
        db.rollback()
        run = db.get(PatchRun, run.id)
        s = run.system
        status, summary = "fehler", str(exc)

    # Nachscan: Historie und Findings aktualisieren, dann Änderungen diesem Lauf zuordnen
    if ansible_started:
        progress.step("Nachscan: Ergebnis prüfen und Historie aktualisieren")
        try:
            (scan_fn or (lambda: run_scan(db, trigger=f"nach Patchlauf {run.id}", system_ids=[s.id],
                                          actor=run.requested_by)))()
            run = db.get(PatchRun, run.id)
            start = _aware(run.started_at) - timedelta(seconds=60)  # Toleranz für Uhrenabweichung
            changed = [e for e in db.execute(select(PatchHistoryEntry).where(
                PatchHistoryEntry.system_id == s.id, PatchHistoryEntry.ts >= start,
                PatchHistoryEntry.patch_run_id.is_(None))).scalars() if _from_portal(e)]
            for e in changed:
                e.via_portal, e.patch_run_id = True, run.id
            run.packages_changed = len(changed)
            note(f"Nachscan abgeschlossen, {len(changed)} Paketänderungen diesem Lauf zugeordnet.")
        except Exception as exc:  # noqa: BLE001
            log.exception("Nachscan nach Patchlauf %s fehlgeschlagen", run.id)
            note(f"Nachscan fehlgeschlagen: {exc}")

    if run.snapshot_name:
        # Erst jetzt, damit das Löschen den Patchlauf weder verzögert noch gefährdet
        db.commit()  # Zuordnung der Paketänderungen sichern, falls das Aufräumen zurückgerollt wird
        progress.step("Ältere Snapshots aufräumen")
        try:
            px = (proxmox_factory or proxmox.Proxmox)()
            try:
                old = snapshots.prune_vm(db, px, run.snapshot_vmid, s)
            finally:
                px.close()
            if old:
                note(f"Ältere Snapshots gelöscht: {', '.join(old)}.")
        except Exception as exc:  # noqa: BLE001
            log.exception("Snapshots nach Patchlauf %s nicht aufgeräumt", run.id)
            db.rollback()
            note(f"Ältere Snapshots konnten nicht gelöscht werden, nächster Versuch morgen früh: {exc}")

    _finish(db, run, status, summary, lines)
    audit.log_event(db, "patch.finish", system=s, details={
        "lauf": run.id, "status": run.status, "pakete": run.packages_changed, "neustart": run.rebooted,
        "neustart_ausstehend": run.reboot_pending, "snapshot": run.snapshot_name, "log_sha256": run.log_sha256,
        "zusammenfassung": run.summary[:500]})
    try:
        subject, html = build_patch_result(db, run)
        (mail_fn or send_mail)(subject, html)
    except Exception:  # noqa: BLE001
        log.exception("Ergebnis-Mail zu Patchlauf %s fehlgeschlagen", run.id)
    return run


def next_waiting(db: Session) -> PatchRun | None:
    q = select(PatchRun).where(PatchRun.status == "wartend").order_by(PatchRun.id).limit(1)
    if db.bind.dialect.name == "postgresql":
        q = q.with_for_update(skip_locked=True)
    return db.execute(q).scalar()


def recover_stale(db: Session) -> int:
    """Läufe, die beim Neustart des Workers noch auf „läuft“ standen, als abgebrochen markieren."""
    n = 0
    for run in db.execute(select(PatchRun).where(PatchRun.status == "laeuft")).scalars():
        run.status, run.finished_at = "abgebrochen", now()
        run.summary = ("Worker wurde während des Laufs neu gestartet. Zustand des Systems prüfen."
                       + (f" Letzter bekannter Schritt: {run.step}." if run.step else ""))
        run.step, run.step_detail, run.step_done, run.step_total, run.step_started_at = "", "", 0, 0, None
        if run.log:
            run.log_sha256 = hashlib.sha256(run.log.encode()).hexdigest()
        audit.log_event(db, "patch.finish", system=run.system, commit=False,
                        details={"lauf": run.id, "status": run.status})
        n += 1
    db.commit()
    return n
