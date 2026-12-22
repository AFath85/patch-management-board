"""Patch-Historie: tatsächlich durchgeführte Paketänderungen je System erfassen (ISMS-Nachweis).

- Debian/Ubuntu: /var/log/apt/history.log (inkl. rotierter .gz-Dateien). Enthält Zeitpunkt, Befehl und Auslöser,
  also auch Updates von unattended-upgrades oder manuell per SSH.
- RHEL-Familie: Vergleich der rpm-Paketliste mit dem Stand des vorigen Scans; Zeitpunkt = rpm-Installationszeit.
  Funktioniert unabhängig von dnf 4/dnf 5. Der erste Scan legt nur die Basis an.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Finding, PatchHistoryEntry, System
from . import debver


@dataclass
class HistoryChange:
    ts: datetime
    transaction_key: str
    action: str  # upgrade | install | remove | downgrade | reinstall
    package: str
    old_version: str = ""
    new_version: str = ""
    requested_by: str = ""
    command: str = ""
    source: str = "apt"


_APT_ACTIONS = {"Upgrade": "upgrade", "Install": "install", "Remove": "remove", "Purge": "remove",
                "Downgrade": "downgrade", "Reinstall": "reinstall"}
_pkg_re = re.compile(r"([^\s,()]+) \(([^)]*)\)")


def _strip_arch(name: str) -> str:
    return name.split(":", 1)[0]


def host_tzinfo(name: str, fallback):
    """IANA-Name oder Offset (+0100) des Zielsystems als tzinfo; sonst die Portal-Zeitzone."""
    from datetime import timedelta
    if name and re.fullmatch(r"[+-]\d{4}", name):
        sign = 1 if name[0] == "+" else -1
        return timezone(sign * timedelta(hours=int(name[1:3]), minutes=int(name[3:5])))
    if name:
        try:
            return ZoneInfo(name)
        except Exception:  # noqa: BLE001
            pass
    return fallback


def parse_apt_history(text: str, tz) -> list[HistoryChange]:
    """Liest /var/log/apt/history.log (Blöcke von Start-Date bis End-Date)."""
    out: list[HistoryChange] = []
    for block in re.split(r"\n\s*\n", text.replace("\r", "")):
        fields: dict[str, str] = {}
        for line in block.strip().splitlines():
            if ": " in line:
                k, v = line.split(": ", 1)
                fields[k.strip()] = v.strip()
        start = fields.get("Start-Date")
        if not start:
            continue
        try:
            ts = datetime.strptime(" ".join(start.split()), "%Y-%m-%d %H:%M:%S").replace(tzinfo=tz)
        except ValueError:
            continue
        key = "apt:" + ts.strftime("%Y-%m-%dT%H:%M:%S")
        who = fields.get("Requested-By", "")
        cmd = fields.get("Commandline", "")
        if not who and "unattended-upgrade" in cmd:
            who = "unattended-upgrades"
        for label, action in _APT_ACTIONS.items():
            for name, versions in _pkg_re.findall(fields.get(label, "")):
                parts = [p.strip() for p in versions.split(",")]
                if action in ("upgrade", "downgrade"):
                    old, new = (parts + ["", ""])[:2]
                elif action == "remove":
                    old, new = parts[0], ""
                else:  # install / reinstall: (version[, automatic])
                    old, new = "", parts[0]
                out.append(HistoryChange(ts.astimezone(timezone.utc), key, action, _strip_arch(name), old, new,
                                         who, cmd, "apt"))
    return out


def parse_rpm_list(text: str) -> list[tuple[str, str, int]]:
    """`rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{INSTALLTIME}\\n'` -> [(name, version, installtime)]"""
    out = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        name, ver = parts[0], parts[1].replace("(none):", "")
        ver = ver[2:] if ver.startswith("0:") else ver
        try:
            itime = int(parts[2]) if len(parts) > 2 else 0
        except ValueError:
            itime = 0
        out.append((name, ver, itime))
    return out


def rpm_snapshot(pkgs: list[tuple[str, str, int]]) -> dict[str, list[str]]:
    snap: dict[str, list[str]] = {}
    for name, ver, _ in pkgs:
        snap.setdefault(name, []).append(ver)
    return {k: sorted(v) for k, v in snap.items()}


def diff_rpm(old: dict[str, list[str]], pkgs: list[tuple[str, str, int]], scan_time: datetime) -> list[HistoryChange]:
    """Vergleicht den alten Paketstand mit dem neuen. Paare aus entfernt+hinzugefügt gleichen Namens = Update."""
    itimes = {(n, v): t for n, v, t in pkgs}
    new = rpm_snapshot(pkgs)
    out: list[HistoryChange] = []
    for name in sorted(set(old) | set(new)):
        before, after = set(old.get(name, [])), set(new.get(name, []))
        added, removed = sorted(after - before), sorted(before - after)
        while added and removed and len(after) == 1 and len(before) == 1:
            nv, ov = added.pop(), removed.pop()
            t = itimes.get((name, nv), 0)
            ts = datetime.fromtimestamp(t, timezone.utc) if t else scan_time
            action = "upgrade" if debver.compare_rpm(nv, ov) > 0 else "downgrade"
            out.append(HistoryChange(ts, f"rpm:{int(ts.timestamp())}", action, name, ov, nv, source="rpm"))
        for nv in added:
            t = itimes.get((name, nv), 0)
            ts = datetime.fromtimestamp(t, timezone.utc) if t else scan_time
            prev = max(before, key=_rpm_key) if before else ""
            out.append(HistoryChange(ts, f"rpm:{int(ts.timestamp())}", "install", name, prev, nv, source="rpm"))
        for ov in removed:
            out.append(HistoryChange(scan_time, f"rpm-entfernt:{int(scan_time.timestamp())}", "remove", name, ov, "",
                                     source="rpm"))
    return out


def _rpm_key(v: str):
    from functools import cmp_to_key
    return cmp_to_key(debver.compare_rpm)(v)


def store_history(db: Session, system: System, changes: list[HistoryChange],
                  source_of: dict[str, str] | None = None) -> int:
    """Speichert neue Einträge (doppelte werden übersprungen). Rückgabe: Anzahl neuer Einträge."""
    if not changes:
        return 0
    source_of = source_of or {}
    keys = {c.transaction_key for c in changes}
    existing = set(db.execute(
        select(PatchHistoryEntry.transaction_key, PatchHistoryEntry.package, PatchHistoryEntry.action)
        .where(PatchHistoryEntry.system_id == system.id, PatchHistoryEntry.transaction_key.in_(keys))).all())
    n = 0
    for c in changes:
        k = (c.transaction_key, c.package[:255], c.action)
        if k in existing:
            continue
        existing.add(k)
        db.add(PatchHistoryEntry(
            system_id=system.id, ts=c.ts, source=c.source, transaction_key=c.transaction_key[:120], action=c.action,
            package=c.package[:255], source_package=source_of.get(c.package, c.package)[:255],
            old_version=c.old_version[:255], new_version=c.new_version[:255], requested_by=c.requested_by[:255],
            command=c.command[:2000]))
        n += 1
    db.flush()
    return n


def load_snapshot(system: System) -> dict[str, list[str]] | None:
    if not system.installed_snapshot:
        return None
    try:
        return json.loads(system.installed_snapshot)
    except ValueError:
        return None


# ---------- Verknüpfung mit behobenen CVEs ----------

def _cmp(source: str):
    return debver.compare_rpm if source == "rpm" else debver.compare


def fixed_cves(entry: PatchHistoryEntry, findings: list[Finding]) -> list[str]:
    """CVEs, die diese Paketänderung nachweislich behoben hat (Fix-Version erreicht, vorher nicht)."""
    if entry.action not in ("upgrade", "install") or not entry.new_version:
        return []
    cmp = _cmp(entry.source)
    names = {entry.package, entry.source_package}
    out = []
    for f in findings:
        if f.package not in names or not f.fixed_version:
            continue
        try:
            if cmp(f.fixed_version, entry.new_version) > 0:
                continue
            if entry.old_version and cmp(f.fixed_version, entry.old_version) <= 0:
                continue
        except Exception:  # noqa: BLE001 - unvergleichbare Versionen ignorieren
            continue
        out.append(f.cve_id)
    return sorted(set(out))
