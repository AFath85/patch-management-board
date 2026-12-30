"""Startet das Patch-Playbook per ansible-runner gegen genau ein System.

Der SSH-Hostschlüssel wird vorab gegen den Fingerabdruck geprüft, den der Scan gelernt hat (Trust on first use),
und als known_hosts-Datei an Ansible übergeben. Ohne bekannten Fingerabdruck wird nicht gepatcht.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import asyncssh

from ..config import settings

log = logging.getLogger(__name__)

PLAYBOOK = Path(__file__).resolve().parent.parent / "ansible" / "patch.yml"


class PatchError(Exception):
    pass


@dataclass
class ExecResult:
    ok: bool
    log: str
    stats: dict = field(default_factory=dict)
    error: str = ""


async def _fetch_host_key(address: str, port: int) -> asyncssh.SSHKey:
    return await asyncio.wait_for(asyncssh.get_server_host_key(address, port), timeout=30)


def pinned_known_hosts(address: str, port: int, expected_fp: str, fetch=None) -> str:
    """Liefert eine known_hosts-Zeile, wenn der Hostschlüssel zum gespeicherten Fingerabdruck passt."""
    if not expected_fp:
        raise PatchError("SSH-Hostschlüssel des Systems ist noch unbekannt. Zuerst einen Scan ausführen.")
    try:
        key = (fetch or (lambda a, p: asyncio.run(_fetch_host_key(a, p))))(address, port)
    except Exception as exc:  # noqa: BLE001
        raise PatchError(f"SSH-Verbindung zu {address}:{port} fehlgeschlagen: {exc}") from exc
    fp = key.get_fingerprint("sha256")
    if fp != expected_fp:
        raise PatchError(f"SSH-Hostschlüssel hat sich geändert (erwartet {expected_fp}, erhalten {fp}). Abbruch.")
    host = address if port == 22 else f"[{address}]:{port}"
    return f"{host} {key.export_public_key('openssh').decode().strip()}\n"


def run_playbook(address: str, port: int, known_hosts: str, extravars: dict, timeout: int | None = None,
                 on_event=None, playbook: str | None = None) -> ExecResult:
    """on_event(ereignis, zeile) wird für jedes Ansible-Ereignis aufgerufen, zum Beispiel für die Live-Anzeige.
    playbook ist der Inhalt des Playbooks, ohne Angabe gilt das ausgelieferte."""
    import ansible_runner  # erst hier laden: schwergewichtig und nur im Worker nötig

    key_path = settings.patch_ssh_key_path
    if not (os.path.isfile(key_path) and os.access(key_path, os.R_OK)):
        raise PatchError(f"Patch-Schlüssel {key_path} nicht lesbar. Siehe Installationsanleitung, Abschnitt Patch-Konto.")
    os.makedirs(settings.patch_work_dir, exist_ok=True)
    work = tempfile.mkdtemp(prefix="run-", dir=settings.patch_work_dir)
    try:
        kh = Path(work) / "known_hosts"
        kh.write_text(known_hosts)
        pb = PLAYBOOK
        if playbook is not None:
            pb = Path(work) / "patch.yml"
            pb.write_text(playbook, encoding="utf-8")
        ssh_args = (f"-o UserKnownHostsFile={kh} -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes "
                    "-o ControlMaster=no -o ServerAliveInterval=30")
        inventory = {"all": {"hosts": {"ziel": {
            "ansible_host": address, "ansible_port": port, "ansible_user": settings.patch_ssh_user,
            "ansible_ssh_private_key_file": key_path, "ansible_ssh_common_args": ssh_args,
            "ansible_python_interpreter": settings.patch_python_interpreter}}}}
        lines: list[str] = []
        secret = extravars.get("pp_vm_password") or ""

        def clean(text: str) -> str:
            # Sicherheitsnetz zusätzlich zu no_log im Playbook
            return text.replace(secret, "***") if secret else text

        def handle(ev: dict) -> bool:
            line = clean(ev.get("stdout") or "")
            lines.append(line)
            if on_event:
                try:
                    on_event(ev, line)
                except Exception:  # noqa: BLE001 - die Anzeige darf den Patchlauf nie stören
                    log.exception("Live-Stand konnte nicht verarbeitet werden")
            return True

        r = ansible_runner.run(
            private_data_dir=work, playbook=str(pb), inventory=inventory, extravars=extravars,
            quiet=True, timeout=timeout or settings.patch_timeout_seconds,
            envvars={"ANSIBLE_HOST_KEY_CHECKING": "True", "ANSIBLE_NOCOLOR": "1", "ANSIBLE_RETRY_FILES_ENABLED": "0",
                     "ANSIBLE_STDOUT_CALLBACK": "default", "ANSIBLE_SHOW_CUSTOM_STATS": "1",
                     "ANSIBLE_INJECT_FACT_VARS": "False",
                     # keine Modulaufrufe samt Parametern ins Journal des Zielsystems schreiben
                     "ANSIBLE_NO_TARGET_SYSLOG": "True", "ANSIBLE_DEPRECATION_WARNINGS": "False",
                     "ANSIBLE_HOME": f"{work}/.ansible", "ANSIBLE_LOCAL_TEMP": f"{work}/.ansible/tmp",
                     "ANSIBLE_SSH_CONTROL_PATH_DIR": f"{work}/.ansible/cp"},
            event_handler=handle,
            settings={"suppress_ansible_output": True},
        )
        stats: dict = {}
        failed_msgs: list[str] = []
        for ev in r.events:
            data = ev.get("event_data") or {}
            if ev.get("event") == "playbook_on_stats":
                stats = data.get("artifact_data") or {}
            elif ev.get("event") in ("runner_on_failed", "runner_on_unreachable") and not data.get("ignore_errors"):
                msg = str((data.get("res") or {}).get("msg") or "").strip()
                if msg and "censored" not in msg:
                    failed_msgs.append(f"{data.get('task', '')}: {clean(msg)[:500]}")
        log = "\n".join(x for x in lines if x)
        ok = r.status == "successful" and r.rc == 0
        err = "" if ok else (f"Zeitüberschreitung nach {timeout or settings.patch_timeout_seconds} s"
                             if r.status == "timeout" else f"Ansible-Status {r.status}, Rückgabewert {r.rc}")
        if failed_msgs and not ok:
            err = " | ".join(failed_msgs[:3]) + f" ({err})"
        return ExecResult(ok=ok, log=log, stats=json.loads(json.dumps(stats, default=str)), error=err)
    finally:
        shutil.rmtree(work, ignore_errors=True)
