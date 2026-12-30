"""Schlanker Proxmox-VE-API-Client für Snapshots vor dem Patchen (API-Token, kein Passwort).

Benötigte Rechte des Tokens: VM.Audit und VM.Snapshot auf /vms (siehe docs/INSTALLATION.md).
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from ..config import settings


class ProxmoxError(Exception):
    pass


def configured() -> bool:
    return bool(settings.proxmox_url and settings.proxmox_token_id and settings.proxmox_token_secret)


def snapshot_name(run_id: int, when: datetime) -> str:
    # Proxmox: beginnt mit Buchstabe, nur [A-Za-z0-9_-], max. 40 Zeichen
    return f"patchportal-{run_id}-{when.strftime('%Y%m%d%H%M')}"


def is_portal_snapshot(name: str) -> bool:
    return bool(re.fullmatch(r"patchportal-\d+-\d{12}", name))


def valid_snapshot_name(name: str) -> bool:
    return name != "current" and bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,39}", name))


class Proxmox:
    def __init__(self, client: httpx.Client | None = None, timeout: float = 30):
        if not configured() and client is None:
            raise ProxmoxError("Proxmox-API ist nicht konfiguriert (PROXMOX_URL, PROXMOX_TOKEN_ID, PROXMOX_TOKEN_SECRET).")
        verify: bool | str = settings.proxmox_ca_file or settings.proxmox_verify_tls
        try:
            self.c = client or httpx.Client(
                base_url=f"{settings.proxmox_url}/api2/json", verify=verify, timeout=timeout,
                headers={"Authorization": f"PVEAPIToken={settings.proxmox_token_id}={settings.proxmox_token_secret}"})
        except OSError as exc:
            raise ProxmoxError(f"CA-Zertifikat {settings.proxmox_ca_file} nicht lesbar (PROXMOX_CA_FILE): {exc}") from exc

    def close(self) -> None:
        self.c.close()

    def _req(self, method: str, path: str, **kw):
        try:
            r = self.c.request(method, path, **kw)
        except httpx.HTTPError as exc:
            raise ProxmoxError(f"Proxmox nicht erreichbar: {exc}") from exc
        if r.status_code >= 400:
            raise ProxmoxError(f"Proxmox {method} {path}: HTTP {r.status_code} {r.text[:300]}")
        return r.json().get("data")

    def guests(self) -> dict[int, dict]:
        """Alle sichtbaren QEMU-VMs nach VMID (Felder u. a. name, node)."""
        return {int(r["vmid"]): r for r in self._req("GET", "/cluster/resources", params={"type": "vm"}) or []
                if r.get("type") == "qemu"}

    def find_node(self, vmid: int) -> str:
        for res in self._req("GET", "/cluster/resources", params={"type": "vm"}) or []:
            if int(res.get("vmid", -1)) == vmid:
                if res.get("type") != "qemu":
                    raise ProxmoxError(f"VMID {vmid} ist kein QEMU-Gast ({res.get('type')}). Nur VMs werden unterstützt.")
                return res["node"]
        raise ProxmoxError(f"VMID {vmid} nicht gefunden oder Token ohne VM.Audit-Recht.")

    def _wait(self, node: str, upid: str, timeout: int = 900) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            st = self._req("GET", f"/nodes/{node}/tasks/{upid}/status") or {}
            if st.get("status") == "stopped":
                if st.get("exitstatus") != "OK":
                    raise ProxmoxError(f"Proxmox-Aufgabe fehlgeschlagen: {st.get('exitstatus')}")
                return
            time.sleep(2)
        raise ProxmoxError("Zeitüberschreitung beim Warten auf Proxmox.")

    def create_snapshot(self, vmid: int, name: str, description: str) -> str:
        node = self.find_node(vmid)
        upid = self._req("POST", f"/nodes/{node}/qemu/{vmid}/snapshot",
                         data={"snapname": name, "description": description[:200], "vmstate": 0})
        self._wait(node, upid)
        return node

    def snapshots(self, node: str, vmid: int) -> list[dict]:
        """Snapshots der VM, älteste zuerst. Eine Größe liefert die Proxmox-API nicht."""
        out = [{"name": s["name"], "description": (s.get("description") or "").strip(), "vmstate": bool(s.get("vmstate")),
                "created": datetime.fromtimestamp(int(s["snaptime"]), timezone.utc) if s.get("snaptime") else None,
                "portal": is_portal_snapshot(s["name"])}
               for s in self._req("GET", f"/nodes/{node}/qemu/{vmid}/snapshot") or [] if s.get("name") != "current"]
        oldest = datetime.min.replace(tzinfo=timezone.utc)
        return sorted(out, key=lambda s: (s["created"] or oldest, s["name"]))

    def delete_snapshot(self, node: str, vmid: int, name: str, manual: bool = False) -> None:
        """Automatisch nur Portal-Snapshots; mit manual=True (Klick im Portal) auch von Hand angelegte."""
        if not valid_snapshot_name(name):
            raise ProxmoxError(f"Ungültiger Snapshot-Name: {name}")
        if not manual and not is_portal_snapshot(name):
            raise ProxmoxError(f"Snapshot {name} wurde nicht vom Portal angelegt und wird nicht gelöscht.")
        upid = self._req("DELETE", f"/nodes/{node}/qemu/{vmid}/snapshot/{quote(name, safe='')}")
        self._wait(node, upid)
