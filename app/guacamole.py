"""Erzeugt kurzlebige, verschlüsselte Anmeldedaten für Apache Guacamole (Erweiterung guacamole-auth-json).

Format laut Guacamole: JSON wird mit HMAC-SHA256 (geheimer Schlüssel) signiert, die Signatur roh vor das JSON
gesetzt, das Ganze mit AES-128-CBC (gleicher Schlüssel, IV aus Nullen) verschlüsselt und base64-kodiert.
Der Browser wird anschließend auf  <guacamole>/#/?data=<...>  geleitet. Der Teil nach "#" wird nicht an
Server gesendet und landet daher nicht in Access-Logs. Hat der User genau eine Verbindung, öffnet Guacamole
sie direkt.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from urllib.parse import quote

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .config import settings


class GuacamoleConfigError(Exception):
    pass


def _key() -> bytes:
    key_hex = settings.guac_json_secret_key
    if not re.fullmatch(r"[0-9a-fA-F]{32}", key_hex or ""):
        raise GuacamoleConfigError("GUAC_JSON_SECRET_KEY muss 32 Hex-Zeichen (128 Bit) lang sein.")
    return bytes.fromhex(key_hex)


def encrypt_payload(payload: dict, key: bytes | None = None) -> str:
    key = key or _key()
    data = json.dumps(payload, separators=(",", ":")).encode()
    signature = hmac.new(key, data, hashlib.sha256).digest()
    padder = padding.PKCS7(128).padder()
    plain = padder.update(signature + data) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).encryptor()
    return base64.b64encode(enc.update(plain) + enc.finalize()).decode()


def decrypt_payload(token: str, key: bytes) -> dict:
    """Nur für Tests / Fehlersuche."""
    dec = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).decryptor()
    raw = dec.update(base64.b64decode(token)) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    raw = unpadder.update(raw) + unpadder.finalize()
    sig, data = raw[:32], raw[32:]
    if not hmac.compare_digest(sig, hmac.new(key, data, hashlib.sha256).digest()):
        raise ValueError("Signatur ungültig")
    return json.loads(data)


def _safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s)[:60]


def build_connection(system, protocol: str, username: str, secret: dict, domain: str, portal_user: str) -> dict:
    params: dict[str, str] = {"hostname": system.address}
    if protocol == "ssh":
        params.update({
            "port": str(system.ssh_port),
            "username": username,
            "color-scheme": "gray-black",
            "font-size": "12",
            "scrollback": "2000",
        })
        if secret.get("private_key"):
            params["private-key"] = secret["private_key"]
            if secret.get("passphrase"):
                params["passphrase"] = secret["passphrase"]
        elif secret.get("password"):
            params["password"] = secret["password"]
    elif protocol == "rdp":
        params.update({
            "port": str(system.rdp_port),
            "username": username,
            "password": secret.get("password", ""),
            "security": "any",
            "ignore-cert": "true" if settings.guac_rdp_ignore_cert else "false",
            "resize-method": "display-update",
            "enable-wallpaper": "false",
        })
        if domain:
            params["domain"] = domain
    else:
        raise ValueError(f"Unbekanntes Protokoll {protocol}")

    if settings.guac_recording_enabled:
        name = f"{_safe(system.name)}-{_safe(portal_user)}-${{GUAC_DATE}}-${{GUAC_TIME}}"
        params.update({
            "recording-path": settings.guac_recording_path,
            "recording-name": name,
            "create-recording-path": "true",
        })
        if protocol == "ssh":
            params.update({
                "typescript-path": settings.guac_recording_path,
                "typescript-name": name + ".typescript",
                "create-typescript-path": "true",
            })
    return {"protocol": protocol, "parameters": params}


def build_launch_url(system, protocol: str, username: str, secret: dict, domain: str, portal_user: str) -> str:
    conn_name = f"{system.name} ({protocol.upper()})"
    payload = {
        "username": portal_user,
        "expires": int((time.time() + settings.guac_token_ttl_seconds) * 1000),
        "singleUse": True,
        "connections": {conn_name: build_connection(system, protocol, username, secret, domain, portal_user)},
    }
    token = encrypt_payload(payload)
    return f"{settings.guac_public_path}/#/?data={quote(token, safe='')}"
