"""Live-Stand eines laufenden Patchlaufs: aktueller Schritt, Fortschritt und bisheriges Protokoll.

Der Worker schreibt den Stand während des Laufs in die Datenbank, das Portal zeigt ihn an. Fehler beim Schreiben
dürfen den Patchlauf nie beeinflussen und werden deshalb nur im Worker-Log vermerkt.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import update
from sqlalchemy.orm import Session

from ..config import settings
from ..models import PatchRun

log = logging.getLogger(__name__)

# Aufgabennamen aus app/ansible/patch.yml. Die erste liefert die VM-Liste, die zweite läuft als Schleife darüber.
VM_LIST_TASK = "Laufende VMware-VMs auflisten"
VM_SUSPEND_TASK = "Laufende VMware-VMs suspendieren"

ITEM_EVENTS = ("runner_item_on_ok", "runner_item_on_failed", "runner_item_on_skipped")


def vm_name(vmx: str) -> str:
    name = vmx.strip().rsplit("/", 1)[-1]
    return name[:-4] if name.lower().endswith(".vmx") else name


class RunProgress:
    """Nutzt die Session des Laufs. Aufrufe nur aus dem Thread, der den Lauf ausführt."""

    def __init__(self, db: Session, run_id: int, lines: list[str], min_interval: float = 2.0):
        self.db, self.run_id, self.lines = db, run_id, lines
        self.live: list[str] = []  # Ansible-Ausgabe, solange das Playbook läuft
        self.update_count = 0
        self.min_interval = min_interval
        self._last_write = 0.0
        self._vms: list[str] = []
        self._task, self._items = "", 0

    def _write(self, **values) -> None:
        text = "\n".join(self.lines + self.live)
        try:
            self.db.execute(update(PatchRun).where(PatchRun.id == self.run_id).values(log=text, **values))
            self.db.commit()
        except Exception:  # noqa: BLE001
            log.exception("Live-Stand von Patchlauf %s konnte nicht gespeichert werden", self.run_id)
            self.db.rollback()
        self._last_write = time.monotonic()

    def step(self, name: str, detail: str = "", done: int = 0, total: int = 0) -> None:
        self._write(step=name[:200], step_detail=detail[:300], step_done=done, step_total=total,
                    step_started_at=datetime.now(timezone.utc))

    def _vm_progress(self, done: int) -> dict:
        total = len(self._vms)
        detail = ""
        if done < total:
            clock = datetime.now(ZoneInfo(settings.timezone)).strftime("%H:%M")
            detail = f"VM {done + 1} von {total}: {vm_name(self._vms[done])}, seit {clock} Uhr"
        return {"detail": detail, "done": done, "total": total}

    def on_event(self, ev: dict, line: str) -> None:
        """Verarbeitet ein Ereignis von ansible-runner. `line` ist die bereits bereinigte Ausgabe."""
        if line:
            self.live.append(line)
        kind, data = ev.get("event"), ev.get("event_data") or {}
        task = str(data.get("task") or "")
        if kind == "playbook_on_task_start":
            self._task, self._items = task, 0
            if task == VM_SUSPEND_TASK and self._vms:
                self.step(task, **self._vm_progress(0))
            elif "updates einspielen" in task.lower() and self.update_count:
                self.step(task, f"{self.update_count} Updates laut letztem Scan. Einzelheiten erscheinen, "
                                "sobald der Schritt fertig ist.")
            else:
                self.step(task)
        elif kind == "runner_on_ok" and task == VM_LIST_TASK:
            out = (data.get("res") or {}).get("stdout_lines") or []
            self._vms = [str(x) for x in out if str(x).strip()]
        elif kind in ITEM_EVENTS and self._task == VM_SUSPEND_TASK and self._vms:
            # Der Schritt läuft mit no_log. Deshalb nur zählen und den Namen aus der Liste nehmen.
            self._items = min(self._items + 1, len(self._vms))
            p = self._vm_progress(self._items)
            self._write(step_detail=p["detail"][:300], step_done=p["done"], step_total=p["total"])
        elif line and time.monotonic() - self._last_write >= self.min_interval:
            self._write()
