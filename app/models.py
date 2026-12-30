"""Datenmodell. Bewusst datenbankneutral gehalten (PostgreSQL im Betrieb, SQLite in Tests)."""
from __future__ import annotations

from datetime import date, datetime, timezone

from sqlalchemy import (
    Boolean, Date, DateTime, Float, ForeignKey, Integer, LargeBinary, String, Text, UniqueConstraint, Index,
)
from sqlalchemy.sql.expression import false, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


PRIORITIES = ["kritisch", "hoch", "mittel", "niedrig"]
PROTECTION_NEEDS = ["normal", "hoch", "sehr_hoch"]
OS_FAMILIES = ["linux", "windows", "sonstiges"]

# Patch-Steuerung pro System
PATCH_CLASSES = {
    "unkritisch": "unkritisch (kurze Auszeit jederzeit vertretbar, automatisch im Fenster)",
    "kritisch": "kritisch (nur nach Freigabe im Wartungsfenster)",
    "manuell": "manuell (keine Automatik, nur Scan und Nachweis)",
}
PATCH_SCOPES = {"sicherheit": "nur Sicherheitsupdates", "alle": "alle Updates"}
REBOOT_POLICIES = {
    "auto": "automatisch neu starten, wenn nötig",
    "ankuendigen": "nur ankündigen, Neustart manuell",
    "nie": "nie neu starten",
}
# Einstellungen, die eine Systemgruppe an ihre Mitglieder weitergibt. Snapshot, VMID und Zusatzschritte bleiben pro System.
GROUP_POLICY_FIELDS = ("patch_class", "maintenance_window_id", "patch_scope", "reboot_policy", "approval_required",
                       "notify_emails", "notify_lead_hours")
# Vor-/Nach-Schritte (spätere Ansible-Rollen)
PATCH_HOOKS = {
    "firewall_open": "Ausgehende Firewall (iptables OUTPUT) für das Patchen öffnen, danach exakt wiederherstellen",
    "vmware_suspend": "VMware-Workstation-VMs der Nutzer vorher suspendieren, danach Kernelmodule neu bauen",
    "nextcloud_app": "Nextcloud-Anwendung aktualisieren (Wartungsmodus, Updater, occ)",
}
# Paketquellen, deren Sicherheitsmeldungen die CVE-Prüfung kennt (Debian/Ubuntu über OSV).
_DISTRO_ORIGINS = ("debian", "ubuntu")


def is_third_party_origin(origin: str, os_id: str) -> bool:
    """True, wenn ein apt-Update nicht aus den Debian-/Ubuntu-Quellen stammt (z. B. Sury-PHP, Docker, GitLab).

    Für solche Pakete gibt es keine CVE-Zuordnung über die Distro-Advisories. Bei der RHEL-Familie liefert dnf die
    CVE-Zuordnung je Repository selbst, dort wird nichts markiert.
    """
    if os_id not in ("debian", "ubuntu"):
        return False
    return not (origin or "").strip().lower().startswith(_DISTRO_ORIGINS)


WEEKDAYS = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    oid: Mapped[str] = mapped_column(String(64), unique=True, index=True)  # Entra-Objekt-ID
    upn: Mapped[str] = mapped_column(String(255), default="")
    display_name: Mapped[str] = mapped_column(String(255), default="")
    roles: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class System(Base):
    __tablename__ = "systems"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    address: Mapped[str] = mapped_column(String(255))  # IP oder DNS-Name
    os_family: Mapped[str] = mapped_column(String(20), default="linux")
    ssh_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    rdp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    rdp_port: Mapped[int] = mapped_column(Integer, default=3389)
    scan_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    internet_exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    protection_need: Mapped[str] = mapped_column(String(20), default="normal")
    owner_contact: Mapped[str] = mapped_column(String(255), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    # Ergebnis des letzten Scans
    ssh_host_key_fingerprint: Mapped[str] = mapped_column(String(255), default="")  # Trust on first use
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_scan_status: Mapped[str] = mapped_column(String(20), default="")  # ok | fehler | nicht_unterstuetzt
    last_scan_error: Mapped[str] = mapped_column(Text, default="")
    os_name: Mapped[str] = mapped_column(String(255), default="")
    os_id: Mapped[str] = mapped_column(String(50), default="")
    os_version: Mapped[str] = mapped_column(String(50), default="")
    kernel: Mapped[str] = mapped_column(String(120), default="")
    reboot_required: Mapped[bool] = mapped_column(Boolean, default=False)

    # Gruppe. Bei group_policy=True sind die GROUP_POLICY_FIELDS eine Kopie der Gruppeneinstellungen.
    group_id: Mapped[int | None] = mapped_column(
        ForeignKey("system_groups.id", ondelete="SET NULL"), nullable=True, index=True)
    group_policy: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())

    # Patch-Steuerung
    patch_class: Mapped[str] = mapped_column(String(20), default="manuell", server_default="manuell")
    maintenance_window_id: Mapped[int | None] = mapped_column(
        ForeignKey("maintenance_windows.id", ondelete="SET NULL"), nullable=True)
    patch_scope: Mapped[str] = mapped_column(String(20), default="sicherheit", server_default="sicherheit")
    reboot_policy: Mapped[str] = mapped_column(String(20), default="ankuendigen", server_default="ankuendigen")
    approval_required: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    snapshot_before: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    proxmox_vmid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    patch_hooks: Mapped[str] = mapped_column(String(255), default="", server_default="")  # kommagetrennt
    notify_emails: Mapped[str] = mapped_column(Text, default="", server_default="")
    notify_lead_hours: Mapped[int] = mapped_column(Integer, default=24, server_default="24")
    # Paketstand des letzten Scans als JSON {paket: version}; Basis für den Vergleich bei rpm-Systemen
    installed_snapshot: Mapped[str] = mapped_column(Text, default="", server_default="")
    # Passwort verschlüsselter VMware-VMs (z. B. Win11 mit vTPM), versiegelt wie Zugangsdaten (JSON, base64)
    vm_password_sealed: Mapped[str] = mapped_column(Text, default="", server_default="")
    # Start des Wartungsfensters, für das zuletzt eine Ankündigung verschickt wurde
    announced_window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    group = relationship("SystemGroup", back_populates="systems")
    maintenance_window = relationship("MaintenanceWindow", back_populates="systems")
    findings = relationship("Finding", back_populates="system", cascade="all, delete-orphan")
    updates = relationship("PendingUpdate", back_populates="system", cascade="all, delete-orphan")
    credentials = relationship("Credential", back_populates="system", cascade="all, delete-orphan")


class SystemGroup(Base):
    """Gruppe gleichartiger Systeme mit gemeinsamen Patch-Einstellungen.

    Die Einstellungen werden beim Speichern in die Mitglieder kopiert (apply_group_policy). Planung und Ausführung
    lesen deshalb weiterhin nur das einzelne System.
    """
    __tablename__ = "system_groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    patch_class: Mapped[str] = mapped_column(String(20), default="manuell")
    maintenance_window_id: Mapped[int | None] = mapped_column(
        ForeignKey("maintenance_windows.id", ondelete="SET NULL"), nullable=True)
    patch_scope: Mapped[str] = mapped_column(String(20), default="sicherheit")
    reboot_policy: Mapped[str] = mapped_column(String(20), default="ankuendigen")
    approval_required: Mapped[bool] = mapped_column(Boolean, default=True)
    notify_emails: Mapped[str] = mapped_column(Text, default="")
    notify_lead_hours: Mapped[int] = mapped_column(Integer, default=24)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    maintenance_window = relationship("MaintenanceWindow", back_populates="groups")
    systems = relationship("System", back_populates="group", order_by="System.name")


def apply_group_policy(system: System, group: SystemGroup) -> dict:
    """Kopiert die Gruppeneinstellungen in das System. Rückgabe: Änderungen für das Audit-Log."""
    changes = {}
    for field in GROUP_POLICY_FIELDS:
        old, new = getattr(system, field), getattr(group, field)
        if old != new:
            changes[field] = {"alt": old, "neu": new}
            setattr(system, field, new)
    return changes


class MaintenanceWindow(Base):
    """Wiederkehrendes Wartungsfenster (z. B. Di 18:00 für 120 Minuten). Zeiten in der Portal-Zeitzone."""
    __tablename__ = "maintenance_windows"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    weekdays: Mapped[str] = mapped_column(String(20), default="0,1,2,3,4,5,6")  # 0 = Montag
    start_time: Mapped[str] = mapped_column(String(5), default="02:00")  # HH:MM
    duration_minutes: Mapped[int] = mapped_column(Integer, default=120)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    systems = relationship("System", back_populates="maintenance_window")
    groups = relationship("SystemGroup", back_populates="maintenance_window")

    @property
    def weekday_list(self) -> list[int]:
        return sorted({int(x) for x in self.weekdays.split(",") if x.strip().isdigit() and 0 <= int(x) <= 6})


class ChangeFreeze(Base):
    """Sperrzeitraum: keine automatischen Patches (z. B. Jahresabschluss). Datumsangaben inklusive."""
    __tablename__ = "change_freezes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    start_date: Mapped[date] = mapped_column(Date)
    end_date: Mapped[date] = mapped_column(Date)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PatchHistoryEntry(Base):
    """Eine tatsächlich durchgeführte Paketänderung auf einem System (Nachweis für das ISMS).

    Quelle: apt-Historie (/var/log/apt/history.log) bzw. Vergleich der rpm-Paketliste zwischen zwei Scans.
    """
    __tablename__ = "patch_history"
    __table_args__ = (
        UniqueConstraint("system_id", "transaction_key", "package", "action", name="uq_patch_history"),
        Index("ix_patch_history_system_ts", "system_id", "ts"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    system_id: Mapped[int] = mapped_column(ForeignKey("systems.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True))  # Zeitpunkt der Änderung auf dem System
    source: Mapped[str] = mapped_column(String(20))  # apt | rpm | portal
    transaction_key: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(20))  # upgrade | install | remove | downgrade
    package: Mapped[str] = mapped_column(String(255))
    source_package: Mapped[str] = mapped_column(String(255), default="")
    old_version: Mapped[str] = mapped_column(String(255), default="")
    new_version: Mapped[str] = mapped_column(String(255), default="")
    requested_by: Mapped[str] = mapped_column(String(255), default="")
    command: Mapped[str] = mapped_column(Text, default="")
    via_portal: Mapped[bool] = mapped_column(Boolean, default=False)
    patch_run_id: Mapped[int | None] = mapped_column(ForeignKey("patch_runs.id", ondelete="SET NULL"), nullable=True)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    system = relationship("System")


PATCH_RUN_STATES = {
    "wartend": "wartet auf Ausführung",
    "laeuft": "läuft",
    "ok": "erfolgreich",
    "warnung": "erfolgreich mit Warnungen",
    "fehler": "fehlgeschlagen",
    "abgebrochen": "abgebrochen",
}


class PatchRun(Base):
    """Ein Patchlauf auf einem System (automatisch im Wartungsfenster oder manuell ausgelöst)."""
    __tablename__ = "patch_runs"
    __table_args__ = (Index("ix_patch_runs_status", "status"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    system_id: Mapped[int] = mapped_column(ForeignKey("systems.id", ondelete="CASCADE"), index=True)
    # Gruppe des Systems beim Einplanen (Automatik) bzw. Gruppe, für die der Lauf gestartet wurde (manuell)
    group_id: Mapped[int | None] = mapped_column(
        ForeignKey("system_groups.id", ondelete="SET NULL"), nullable=True, index=True)
    trigger: Mapped[str] = mapped_column(String(20))  # automatisch | manuell
    requested_by: Mapped[str] = mapped_column(String(255), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    scope: Mapped[str] = mapped_column(String(20), default="sicherheit")
    reboot_policy: Mapped[str] = mapped_column(String(20), default="ankuendigen")
    status: Mapped[str] = mapped_column(String(20), default="wartend")
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # spätester Start
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    snapshot_name: Mapped[str] = mapped_column(String(40), default="")
    snapshot_node: Mapped[str] = mapped_column(String(120), default="")
    snapshot_vmid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    snapshot_deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Live-Stand während des Laufs, siehe app/patching/progress.py
    step: Mapped[str] = mapped_column(String(200), default="")
    step_detail: Mapped[str] = mapped_column(String(300), default="")
    step_done: Mapped[int] = mapped_column(Integer, default=0)
    step_total: Mapped[int] = mapped_column(Integer, default=0)
    step_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    packages_changed: Mapped[int] = mapped_column(Integer, default=0)
    rebooted: Mapped[bool] = mapped_column(Boolean, default=False)
    reboot_pending: Mapped[bool] = mapped_column(Boolean, default=False)
    summary: Mapped[str] = mapped_column(Text, default="")
    log: Mapped[str] = mapped_column(Text, default="")
    log_sha256: Mapped[str] = mapped_column(String(64), default="")
    # Verwendetes Playbook. Ohne Fremdschlüssel, Versionen werden nie gelöscht. None = ausgeliefertes, nie geändert
    playbook_sha256: Mapped[str] = mapped_column(String(64), default="", server_default="")
    config_version_id: Mapped[int | None] = mapped_column(Integer, nullable=True)

    system = relationship("System")
    group = relationship("SystemGroup")


class AnsibleConfigVersion(Base):
    """Version der im Portal bearbeiteten Ansible-Konfiguration (app/patching/ansible_config.py). Nur anfügen."""
    __tablename__ = "ansible_config_versions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    comment: Mapped[str] = mapped_column(String(500), default="")
    playbook: Mapped[str] = mapped_column(Text, default="")  # leer = mit dem Portal ausgeliefertes Playbook
    playbook_sha256: Mapped[str] = mapped_column(String(64), default="")
    base_sha256: Mapped[str] = mapped_column(String(64), default="")  # ausgeliefertes Playbook, auf dem es beruht
    settings: Mapped[str] = mapped_column(Text, default="{}")  # JSON, nur Abweichungen vom Standard


class Credential(Base):
    """Persönliche Zugangsdaten eines Users für ein System (Envelope-Encryption)."""
    __tablename__ = "credentials"
    __table_args__ = (UniqueConstraint("user_id", "system_id", "protocol", name="uq_cred_user_system_proto"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    system_id: Mapped[int] = mapped_column(ForeignKey("systems.id", ondelete="CASCADE"), index=True)
    protocol: Mapped[str] = mapped_column(String(10))  # ssh | rdp
    username: Mapped[str] = mapped_column(String(255))
    domain: Mapped[str] = mapped_column(String(255), default="")
    secret_type: Mapped[str] = mapped_column(String(20))  # password | ssh_key
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    key_id: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    user = relationship("User")
    system = relationship("System", back_populates="credentials")


class PendingUpdate(Base):
    """Ausstehendes Paket-Update laut Paketmanager (Stand letzter Scan)."""
    __tablename__ = "pending_updates"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    system_id: Mapped[int] = mapped_column(ForeignKey("systems.id", ondelete="CASCADE"), index=True)
    package: Mapped[str] = mapped_column(String(255))
    source_package: Mapped[str] = mapped_column(String(255), default="")
    installed_version: Mapped[str] = mapped_column(String(255), default="")
    available_version: Mapped[str] = mapped_column(String(255), default="")
    is_security: Mapped[bool] = mapped_column(Boolean, default=False)
    origin: Mapped[str] = mapped_column(String(255), default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    system = relationship("System", back_populates="updates")

    @property
    def third_party(self) -> bool:
        return is_third_party_origin(self.origin, self.system.os_id if self.system else "")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(255), default="")
    cvss_source: Mapped[str] = mapped_column(String(50), default="")
    vendor_severity: Mapped[str] = mapped_column(String(30), default="")
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_ransomware: Mapped[str] = mapped_column(String(30), default="")
    nvd_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class Finding(Base):
    """Eine CVE, die auf einem System durch ein verfügbares Update behoben wird."""
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("system_id", "cve_id", "package", name="uq_finding"),
        Index("ix_findings_open", "resolved_at", "priority"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    system_id: Mapped[int] = mapped_column(ForeignKey("systems.id", ondelete="CASCADE"), index=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id"), index=True)
    package: Mapped[str] = mapped_column(String(255))
    installed_version: Mapped[str] = mapped_column(String(255), default="")
    fixed_version: Mapped[str] = mapped_column(String(255), default="")
    advisory: Mapped[str] = mapped_column(String(120), default="")
    priority: Mapped[str] = mapped_column(String(20), default="mittel")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    kev_alert_sent: Mapped[bool] = mapped_column(Boolean, default=False)

    system = relationship("System", back_populates="findings")
    vulnerability = relationship("Vulnerability")


class OsvCache(Base):
    """Zwischenspeicher für OSV-Einträge (Distro-Advisories), damit nicht jede Nacht alles neu geladen wird."""
    __tablename__ = "osv_cache"
    osv_id: Mapped[str] = mapped_column(String(120), primary_key=True)
    modified: Mapped[str] = mapped_column(String(40), default="")
    payload: Mapped[str] = mapped_column(Text)  # JSON: {"cves": [...], "fixed": {pkg: ver}, "severity": ..., "vector": ...}
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScanRun(Base):
    __tablename__ = "scan_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    trigger: Mapped[str] = mapped_column(String(50), default="zeitplan")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="laeuft")
    systems_ok: Mapped[int] = mapped_column(Integer, default=0)
    systems_failed: Mapped[int] = mapped_column(Integer, default=0)
    findings_new: Mapped[int] = mapped_column(Integer, default=0)
    findings_resolved: Mapped[int] = mapped_column(Integer, default=0)
    log: Mapped[str] = mapped_column(Text, default="")


class DailyStat(Base):
    __tablename__ = "daily_stats"
    day: Mapped[date] = mapped_column(Date, primary_key=True)
    kritisch: Mapped[int] = mapped_column(Integer, default=0)
    hoch: Mapped[int] = mapped_column(Integer, default=0)
    mittel: Mapped[int] = mapped_column(Integer, default=0)
    niedrig: Mapped[int] = mapped_column(Integer, default=0)


class Job(Base):
    """Auftragswarteschlange für den Worker. Basis für spätere One-Click-Patches."""
    __tablename__ = "jobs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(40))  # scan_all | scan_system | send_report | kev_check | snapshot_delete
    params: Mapped[str] = mapped_column(Text, default="", server_default="")  # JSON, je nach kind
    system_id: Mapped[int | None] = mapped_column(ForeignKey("systems.id", ondelete="SET NULL"), nullable=True)
    requested_by: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(20), default="wartend")  # wartend | laeuft | fertig | fehler
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    output: Mapped[str] = mapped_column(Text, default="")

    system = relationship("System")


class AuditEvent(Base):
    """Nur anfügbares Audit-Log mit Hash-Kette. In PostgreSQL per Trigger gegen UPDATE/DELETE geschützt."""
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(255), default="")  # Anzeigename / UPN oder "system"
    actor_oid: Mapped[str] = mapped_column(String(64), default="")
    source_ip: Mapped[str] = mapped_column(String(64), default="")
    system_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)  # bewusst ohne FK: bleibt nach Löschen
    system_name: Mapped[str] = mapped_column(String(120), default="")
    action: Mapped[str] = mapped_column(String(60), index=True)
    details: Mapped[str] = mapped_column(Text, default="{}")  # JSON
    prev_hash: Mapped[str] = mapped_column(String(64), default="")
    hash: Mapped[str] = mapped_column(String(64), default="")
