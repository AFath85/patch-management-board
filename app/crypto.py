"""Envelope-Encryption für Zugangsdaten.

Pro Datensatz wird ein zufälliger Datenschlüssel (DEK) erzeugt, der das Geheimnis mit AES-256-GCM
verschlüsselt. Entra-Objekt-ID des Users, System-ID und Protokoll fließen als Zusatzdaten (AAD) ein,
damit ein Datensatz nicht einem anderen User oder System untergeschoben werden kann.
Der DEK wird mit dem Master-Schlüssel (KEK) verpackt.

Annahme MVP: Der KEK kommt aus einer Umgebungsvariable bzw. Docker-Secret. Die Klasse KeyWrapper
ist die Schnittstelle, an der später OpenBao/Vault (Transit-Engine) angebunden werden kann.
"""
from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CryptoError(Exception):
    pass


class KeyWrapper:
    key_id: str

    def wrap(self, dek: bytes, aad: bytes) -> bytes:  # pragma: no cover - Schnittstelle
        raise NotImplementedError

    def unwrap(self, wrapped: bytes, aad: bytes) -> bytes:  # pragma: no cover - Schnittstelle
        raise NotImplementedError


class LocalKeyWrapper(KeyWrapper):
    def __init__(self, master_key_b64: str, key_id: str = "local-v1"):
        if not master_key_b64:
            raise CryptoError("CREDENTIAL_MASTER_KEY ist nicht gesetzt.")
        try:
            key = base64.b64decode(master_key_b64)
        except Exception as exc:  # noqa: BLE001
            raise CryptoError("CREDENTIAL_MASTER_KEY ist kein gültiges Base64.") from exc
        if len(key) != 32:
            raise CryptoError("CREDENTIAL_MASTER_KEY muss 32 Byte (256 Bit) lang sein.")
        self._aes = AESGCM(key)
        self.key_id = key_id

    def wrap(self, dek: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aes.encrypt(nonce, dek, b"dek|" + aad)

    def unwrap(self, wrapped: bytes, aad: bytes) -> bytes:
        try:
            return self._aes.decrypt(wrapped[:12], wrapped[12:], b"dek|" + aad)
        except Exception as exc:  # noqa: BLE001
            raise CryptoError("Datenschlüssel konnte nicht entschlüsselt werden.") from exc


@dataclass
class Sealed:
    ciphertext: bytes
    nonce: bytes
    wrapped_key: bytes
    key_id: str


def build_aad(user_oid: str, system_id: int, protocol: str) -> bytes:
    return f"{user_oid}|{system_id}|{protocol}".encode()


def seal(wrapper: KeyWrapper, secret: dict, aad: bytes) -> Sealed:
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, json.dumps(secret).encode(), aad)
    return Sealed(ciphertext=ct, nonce=nonce, wrapped_key=wrapper.wrap(dek, aad), key_id=wrapper.key_id)


def unseal(wrapper: KeyWrapper, sealed: Sealed, aad: bytes) -> dict:
    if sealed.key_id != wrapper.key_id:
        raise CryptoError(f"Unbekannte Schlüssel-ID {sealed.key_id}.")
    dek = wrapper.unwrap(sealed.wrapped_key, aad)
    try:
        return json.loads(AESGCM(dek).decrypt(sealed.nonce, sealed.ciphertext, aad))
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("Zugangsdaten konnten nicht entschlüsselt werden.") from exc


_wrapper: KeyWrapper | None = None


def get_wrapper() -> KeyWrapper:
    global _wrapper
    if _wrapper is None:
        from .config import settings
        _wrapper = LocalKeyWrapper(settings.credential_master_key)
    return _wrapper


def reset_wrapper() -> None:
    global _wrapper
    _wrapper = None
