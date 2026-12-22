"""Schlanker Proxmox-VE-API-Client für Snapshots vor dem Patchen (API-Token, kein Passwort).

Benötigte Rechte des Tokens: VM.Audit und VM.Snapshot auf /vms (siehe docs/INSTALLATION.md).
"""
from __future__ import annotations

import re
import time
from datetime import datetime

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


class Proxmox:
    def __init__(self, client: httpx.Client | None = None):
        if not configured() and client is None:
            raise ProxmoxError("Proxmox-API ist nicht konfiguriert (PROXMOX_URL, PROXMOX_TOKEN_ID, PROXMOX_TOKEN_SECRET).")
        verify: bool | str = settings.proxmox_ca_file or settings.proxmox_verify_tls
        self.c = client or httpx.Client(
            base_url=f"{settings.proxmox_url}/api2/json", verify=verify, timeout=30,
            headers={"Authorization": f"PVEAPIToken={settings.proxmox_token_id}={settings.proxmox_token_secret}"})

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

    def list_snapshots(self, node: str, vmid: int) -> list[str]:
        return [s["name"] for s in self._req("GET", f"/nodes/{node}/qemu/{vmid}/snapshot") or [] if s.get("name") != "current"]

    def delete_snapshot(self, node: str, vmid: int, name: str) -> None:
        if not is_portal_snapshot(name):
            raise ProxmoxError(f"Snapshot {name} wurde nicht vom Portal angelegt und wird nicht gelöscht.")
        upid = self._req("DELETE", f"/nodes/{node}/qemu/{vmid}/snapshot/{name}")
        self._wait(node, upid)
