"""Systembezogene Geheimnisse für Patchläufe (z. B. Passwort verschlüsselter VMware-VMs).

Verschlüsselt wie die Zugangsdaten (AES-256-GCM, Envelope), gebunden an System-ID und Zweck.
Der Klartext verlässt das Portal nur zur Laufzeit als Ansible-Variable mit no_log.
"""
from __future__ import annotations

import base64
import json

from ..crypto import Sealed, build_aad, get_wrapper, seal, unseal

_PURPOSE = "vm_password"


def _aad(system_id: int) -> bytes:
    return build_aad("system", system_id, _PURPOSE)


def seal_vm_password(system_id: int, password: str) -> str:
    s = seal(get_wrapper(), {"password": password}, _aad(system_id))
    return json.dumps({k: base64.b64encode(v).decode() if isinstance(v, bytes) else v
                       for k, v in {"ct": s.ciphertext, "nonce": s.nonce, "wk": s.wrapped_key, "kid": s.key_id}.items()})


def unseal_vm_password(system_id: int, blob: str) -> str:
    if not blob:
        return ""
    d = json.loads(blob)
    sealed = Sealed(base64.b64decode(d["ct"]), base64.b64decode(d["nonce"]), base64.b64decode(d["wk"]), d["kid"])
    return unseal(get_wrapper(), sealed, _aad(system_id))["password"]
