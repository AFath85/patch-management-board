"""Im Portal bearbeitbare Ansible-Konfiguration: Playbook und Einstellungen der Patchläufe.

Jede Änderung legt eine neue Version an, alte Versionen bleiben unverändert. Es gilt immer die neueste Version.
Ein leeres Playbook bedeutet: das mit dem Portal ausgelieferte (app/ansible/patch.yml).

Automatische Läufe nutzen ein geändertes Playbook erst, wenn ein von Hand gestarteter Lauf damit erfolgreich war.
Bis dahin gilt für sie die letzte erprobte Version. Ein Fehler trifft so nicht nachts alle Systeme auf einmal.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from sqlalchemy import select, text as sql
from sqlalchemy.orm import Session

from .. import audit
from ..config import settings
from ..models import AnsibleConfigVersion, PatchRun
from . import executor

_LOCK_ID = 727212


@dataclass(frozen=True)
class Setting:
    key: str
    attr: str  # Feld in app.config.Settings, liefert den Standardwert
    label: str
    help: str
    unit: str = ""
    min: int = 0
    max: int = 0
    is_text: bool = False

    @property
    def env(self) -> str:
        return self.attr.upper()


SETTINGS = [
    Setting("min_free_mb", "patch_min_free_mb", "Mindestens freier Speicher",
            "Ist auf / oder /var weniger frei, bricht der Lauf ab, bevor etwas geändert wird.", "MB", 50, 1_000_000),
    Setting("timeout_seconds", "patch_timeout_seconds", "Zeitlimit pro Lauf",
            "Danach wird Ansible hart beendet.", "Sekunden", 300, 86_400),
    Setting("suspend_budget_seconds", "patch_vm_suspend_budget_seconds", "Zeit für alle VMware-VMs zusammen",
            "Nur für Hosts mit Zusatzschritt „VMs suspendieren“. Muss kleiner als das Zeitlimit pro Lauf sein.",
            "Sekunden", 60, 86_400),
    Setting("suspend_vm_timeout", "patch_vm_suspend_timeout_seconds", "Zeit pro VMware-VM",
            "So lange darf das Suspendieren einer einzelnen VM dauern.", "Sekunden", 30, 86_400),
    Setting("distro_source_pattern", "patch_distro_source_pattern", "Paketquellen der Distribution",
            "Regulärer Ausdruck auf die URL. Sind diese Quellen nicht erreichbar, bricht der Lauf ab. "
            "Andere Quellen geben nur eine Warnung.", is_text=True),
]


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Effective:
    """Was ein Patchlauf tatsächlich verwendet."""
    version: AnsibleConfigVersion | None  # Version, aus der das Playbook stammt; None = nie etwas geändert
    playbook: str
    sha256: str
    values: dict


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def shipped() -> str:
    return executor.PLAYBOOK.read_text(encoding="utf-8")


def latest(db: Session) -> AnsibleConfigVersion | None:
    return db.execute(select(AnsibleConfigVersion).order_by(AnsibleConfigVersion.id.desc()).limit(1)).scalar()


def playbook_of(v: AnsibleConfigVersion | None) -> str:
    return v.playbook if v and v.playbook else shipped()


def overrides(v: AnsibleConfigVersion | None) -> dict:
    return json.loads(v.settings or "{}") if v else {}


def values(v: AnsibleConfigVersion | None) -> dict:
    own = overrides(v)
    return {s.key: own.get(s.key, getattr(settings, s.attr)) for s in SETTINGS}


def is_proven(db: Session, v: AnsibleConfigVersion | None) -> bool:
    """True für das ausgelieferte Playbook und für jedes, mit dem ein Lauf von Hand erfolgreich war."""
    if v is None or not v.playbook:
        return True
    return db.execute(select(PatchRun.id).where(
        PatchRun.playbook_sha256 == v.playbook_sha256, PatchRun.trigger == "manuell",
        PatchRun.status.in_(("ok", "warnung"))).limit(1)).first() is not None


def effective(db: Session, trigger: str = "manuell") -> Effective:
    newest = v = latest(db)
    if trigger == "automatisch":
        while v is not None and not is_proven(db, v):
            v = db.execute(select(AnsibleConfigVersion).where(AnsibleConfigVersion.id < v.id)
                           .order_by(AnsibleConfigVersion.id.desc()).limit(1)).scalar()
    text = playbook_of(v)
    return Effective(version=v, playbook=text, sha256=sha(text), values=values(newest))


def is_outdated(v: AnsibleConfigVersion | None) -> bool:
    """Eigenes Playbook, dessen Vorlage sich durch ein Portal-Update inzwischen geändert hat."""
    return bool(v and v.playbook and v.base_sha256 != sha(shipped()))


def parse_settings(form) -> dict:
    """Prüft die Formularwerte. Gespeichert wird nur, was vom Standard abweicht."""
    out, vals = {}, {}
    for s in SETTINGS:
        raw = str(form.get(s.key) or "").strip()
        default = getattr(settings, s.attr)
        if not raw:
            val = default
        elif s.is_text:
            val = raw
            if len(val) > 500 or "{{" in val or "{%" in val or "{#" in val:
                raise ConfigError(f"{s.label}: höchstens 500 Zeichen, keine Jinja-Ausdrücke.")
            try:
                re.compile(val)
            except re.error as exc:
                raise ConfigError(f"{s.label}: kein gültiger regulärer Ausdruck ({exc}).")
        else:
            if not re.fullmatch(r"[0-9]{1,9}", raw):
                raise ConfigError(f"{s.label}: Bitte eine ganze Zahl eingeben.")
            val = int(raw)
            if val != default and not s.min <= val <= s.max:
                raise ConfigError(f"{s.label}: erlaubt sind {s.min} bis {s.max} {s.unit}.")
        vals[s.key] = val
        if val != default:
            out[s.key] = val
    if out and vals["suspend_budget_seconds"] >= vals["timeout_seconds"]:
        raise ConfigError("Die Zeit für alle VMware-VMs muss kleiner als das Zeitlimit pro Lauf sein.")
    if out and vals["suspend_vm_timeout"] > vals["suspend_budget_seconds"]:
        raise ConfigError("Die Zeit pro VMware-VM darf nicht größer als die Zeit für alle VMs zusammen sein.")
    return out


def save(db: Session, *, expected_id: int, comment: str, actor_kw: dict, action: str = "geändert",
         playbook: str | None = None, own_settings: dict | None = None, base_sha256: str | None = None) -> AnsibleConfigVersion | None:
    """Legt eine neue Version an. None bei playbook/own_settings = unverändert übernehmen; playbook='' = ausgeliefertes.

    Rückgabe None, wenn sich nichts geändert hat. expected_id ist die Version, auf der die Änderung beruht (0 = keine).
    """
    comment = comment.strip()
    if not comment:
        raise ConfigError("Bitte kurz angeben, was und warum geändert wurde (steht im Audit-Log).")
    if db.bind.dialect.name == "postgresql":
        db.execute(sql("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_ID})
    cur = latest(db)
    if (cur.id if cur else 0) != expected_id:
        raise ConfigError("Die Konfiguration wurde inzwischen von jemand anderem geändert. "
                          "Bitte den aktuellen Stand ansehen und die Änderung dort erneut eintragen.")
    default = shipped()
    old_text, old_own = (cur.playbook if cur else ""), overrides(cur)
    new_text = old_text if playbook is None else playbook
    if new_text == default:
        new_text = ""
    new_own = old_own if own_settings is None else own_settings
    base = (base_sha256 or (cur.base_sha256 if cur and cur.playbook else "") or sha(default)) if new_text else sha(default)
    if new_text == old_text and new_own == old_own and (not cur or base == cur.base_sha256):
        return None
    v = AnsibleConfigVersion(created_by=actor_kw.get("actor", ""), comment=comment[:500], playbook=new_text,
                             playbook_sha256=sha(new_text or default), base_sha256=base,
                             settings=json.dumps(new_own, ensure_ascii=False, sort_keys=True))
    db.add(v)
    db.flush()
    old_vals, new_vals = values(cur), values(v)
    details = {"version": v.id, "vorgang": action, "begruendung": v.comment}
    if new_text != old_text:
        details["playbook_sha256"] = {"alt": sha(old_text or default), "neu": v.playbook_sha256}
        details["playbook"] = "eigenes" if new_text else "ausgeliefertes"
    details.update({k: {"alt": old_vals[k], "neu": new_vals[k]} for k in new_vals if old_vals[k] != new_vals[k]})
    audit.log_event(db, "ansible.update", details=details, **actor_kw)
    return v
