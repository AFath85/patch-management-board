"""Datenmodell. Bewusst datenbankneutral gehalten (PostgreSQL im Betrieb, SQLite in Tests)."""
from __future__ import annotations

from datetime import date, datetime, timezone

from sqlalchemy import (
    Boolean, Date, DateTime, Float, ForeignKey, Integer, LargeBinary, String, Text, UniqueConstraint, Index,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


PRIORITIES = ["kritisch", "hoch", "mittel", "niedrig"]
PROTECTION_NEEDS = ["normal", "hoch", "sehr_hoch"]
OS_FAMILIES = ["linux", "windows", "sonstiges"]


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

    findings = relationship("Finding", back_populates="system", cascade="all, delete-orphan")
    updates = relationship("PendingUpdate", back_populates="system", cascade="all, delete-orphan")
    credentials = relationship("Credential", back_populates="system", cascade="all, delete-orphan")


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
    kind: Mapped[str] = mapped_column(String(40))  # scan_all | scan_system | send_report | kev_check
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
