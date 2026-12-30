"""Zentrale Konfiguration. Alle Werte kommen aus Umgebungsvariablen (siehe .env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None or val == "":
        return default
    return val.strip().lower() in {"1", "true", "yes", "ja", "on"}


def _int(name: str, default: int) -> int:
    val = os.environ.get(name)
    return int(val) if val not in (None, "") else default


def _list(name: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, "").split(",") if x.strip()]


@dataclass
class Settings:
    database_url: str = field(default_factory=lambda: os.environ.get(
        "DATABASE_URL", "postgresql+psycopg://patchportal:patchportal@db:5432/patchportal"))
    secret_key: str = field(default_factory=lambda: os.environ.get("SECRET_KEY", ""))
    public_base_url: str = field(default_factory=lambda: os.environ.get(
        "PUBLIC_BASE_URL", "https://patchportal.local").rstrip("/"))
    timezone: str = field(default_factory=lambda: os.environ.get("TZ", "Europe/Berlin"))

    # Anmeldung
    auth_mode: str = field(default_factory=lambda: os.environ.get("AUTH_MODE", "entra"))  # entra | dev
    entra_tenant_id: str = field(default_factory=lambda: os.environ.get("ENTRA_TENANT_ID", ""))
    entra_client_id: str = field(default_factory=lambda: os.environ.get("ENTRA_CLIENT_ID", ""))
    entra_client_secret: str = field(default_factory=lambda: os.environ.get("ENTRA_CLIENT_SECRET", ""))
    session_max_hours: int = field(default_factory=lambda: _int("SESSION_MAX_HOURS", 8))
    session_idle_minutes: int = field(default_factory=lambda: _int("SESSION_IDLE_MINUTES", 30))
    cookie_secure: bool = field(default_factory=lambda: _bool("COOKIE_SECURE", True))

    # Verschlüsselung der Zugangsdaten (Key Encryption Key, 32 Byte base64)
    credential_master_key: str = field(default_factory=lambda: os.environ.get("CREDENTIAL_MASTER_KEY", ""))

    # Guacamole
    guac_json_secret_key: str = field(default_factory=lambda: os.environ.get("GUAC_JSON_SECRET_KEY", ""))
    guac_public_path: str = field(default_factory=lambda: os.environ.get("GUAC_PUBLIC_PATH", "/guacamole").rstrip("/"))
    guac_token_ttl_seconds: int = field(default_factory=lambda: _int("GUAC_TOKEN_TTL_SECONDS", 60))
    guac_recording_enabled: bool = field(default_factory=lambda: _bool("GUAC_RECORDING_ENABLED", True))
    guac_recording_path: str = field(default_factory=lambda: os.environ.get("GUAC_RECORDING_PATH", "/recordings"))
    guac_rdp_ignore_cert: bool = field(default_factory=lambda: _bool("GUAC_RDP_IGNORE_CERT", True))

    # Scan
    scan_ssh_user: str = field(default_factory=lambda: os.environ.get("SCAN_SSH_USER", "patchscan"))
    scan_ssh_key_path: str = field(default_factory=lambda: os.environ.get("SCAN_SSH_KEY_PATH", "/run/secrets/scan_ssh_key"))
    scan_use_sudo: bool = field(default_factory=lambda: _bool("SCAN_USE_SUDO", True))
    scan_refresh_package_index: bool = field(default_factory=lambda: _bool("SCAN_REFRESH_PACKAGE_INDEX", True))
    scan_cron: str = field(default_factory=lambda: os.environ.get("SCAN_CRON", "0 2 * * *"))
    kev_check_cron: str = field(default_factory=lambda: os.environ.get("KEV_CHECK_CRON", "15 * * * *"))
    scan_timeout_seconds: int = field(default_factory=lambda: _int("SCAN_TIMEOUT_SECONDS", 600))
    nvd_api_key: str = field(default_factory=lambda: os.environ.get("NVD_API_KEY", ""))
    nvd_max_lookups_per_run: int = field(default_factory=lambda: _int("NVD_MAX_LOOKUPS_PER_RUN", 300))

    # Patchen per Ansible (eigenes Konto mit sudo, getrennt vom Scan-Konto)
    patch_ssh_user: str = field(default_factory=lambda: os.environ.get("PATCH_SSH_USER", "patchadm"))
    patch_ssh_key_path: str = field(default_factory=lambda: os.environ.get("PATCH_SSH_KEY_PATH", "/run/secrets/patch_ssh_key"))
    patch_python_interpreter: str = field(default_factory=lambda: os.environ.get("PATCH_PYTHON_INTERPRETER", "/usr/bin/python3"))
    patch_enabled: bool = field(default_factory=lambda: _bool("PATCH_ENABLED", True))
    patch_auto_enabled: bool = field(default_factory=lambda: _bool("PATCH_AUTO_ENABLED", True))
    patch_min_window_minutes: int = field(default_factory=lambda: _int("PATCH_MIN_WINDOW_MINUTES", 30))
    patch_timeout_seconds: int = field(default_factory=lambda: _int("PATCH_TIMEOUT_SECONDS", 7200))
    # Zeitbudget für das Suspendieren aller VMware-VMs zusammen und pro VM (Sekunden)
    patch_vm_suspend_budget_seconds: int = field(default_factory=lambda: _int("PATCH_VM_SUSPEND_BUDGET_SECONDS", 2700))
    patch_vm_suspend_timeout_seconds: int = field(default_factory=lambda: _int("PATCH_VM_SUSPEND_TIMEOUT_SECONDS", 600))
    # Regex auf URLs der Paketquellen der Distribution (eigene Mirrors hier ergänzen)
    patch_distro_source_pattern: str = field(default_factory=lambda: os.environ.get(
        "PATCH_DISTRO_SOURCE_PATTERN", r"(ubuntu\.com|debian\.org|ubuntu\.org)/"))
    patch_min_free_mb: int = field(default_factory=lambda: _int("PATCH_MIN_FREE_MB", 500))
    patch_work_dir: str = field(default_factory=lambda: os.environ.get("PATCH_WORK_DIR", "/tmp/patchportal-runs"))

    # Proxmox-API für Snapshots vor dem Patchen
    proxmox_url: str = field(default_factory=lambda: os.environ.get("PROXMOX_URL", "").rstrip("/"))
    proxmox_token_id: str = field(default_factory=lambda: os.environ.get("PROXMOX_TOKEN_ID", ""))
    proxmox_token_secret: str = field(default_factory=lambda: os.environ.get("PROXMOX_TOKEN_SECRET", ""))
    proxmox_verify_tls: bool = field(default_factory=lambda: _bool("PROXMOX_VERIFY_TLS", True))
    proxmox_ca_file: str = field(default_factory=lambda: os.environ.get("PROXMOX_CA_FILE", ""))
    # 0 = keine Altersgrenze
    snapshot_keep_days: int = field(default_factory=lambda: max(0, _int("SNAPSHOT_KEEP_DAYS", 7)))
    snapshot_keep_count: int = field(default_factory=lambda: max(1, _int("SNAPSHOT_KEEP_COUNT", 2)))

    # Fristen in Stunden je Priorität (Annahme, an Patch-Richtlinie anpassen)
    due_hours_critical: int = field(default_factory=lambda: _int("DUE_HOURS_CRITICAL", 72))
    due_hours_high: int = field(default_factory=lambda: _int("DUE_HOURS_HIGH", 24 * 7))
    due_hours_medium: int = field(default_factory=lambda: _int("DUE_HOURS_MEDIUM", 24 * 30))

    # Mail
    mail_mode: str = field(default_factory=lambda: os.environ.get("MAIL_MODE", "none"))  # graph | smtp | none
    mail_from: str = field(default_factory=lambda: os.environ.get("MAIL_FROM", ""))
    mail_to: list[str] = field(default_factory=lambda: _list("MAIL_TO"))
    mail_client_id: str = field(default_factory=lambda: os.environ.get("MAIL_CLIENT_ID", ""))
    mail_client_secret: str = field(default_factory=lambda: os.environ.get("MAIL_CLIENT_SECRET", ""))
    smtp_host: str = field(default_factory=lambda: os.environ.get("SMTP_HOST", ""))
    smtp_port: int = field(default_factory=lambda: _int("SMTP_PORT", 587))
    smtp_user: str = field(default_factory=lambda: os.environ.get("SMTP_USER", ""))
    smtp_password: str = field(default_factory=lambda: os.environ.get("SMTP_PASSWORD", ""))
    smtp_starttls: bool = field(default_factory=lambda: _bool("SMTP_STARTTLS", True))
    mail_only_if_findings: bool = field(default_factory=lambda: _bool("MAIL_ONLY_IF_FINDINGS", False))

    @property
    def entra_authority(self) -> str:
        return f"https://login.microsoftonline.com/{self.entra_tenant_id}"

    @property
    def redirect_uri(self) -> str:
        return f"{self.public_base_url}/auth/callback"


settings = Settings()


def reload_settings() -> Settings:
    """Für Tests: Einstellungen neu aus der Umgebung lesen."""
    global settings
    new = Settings()
    settings.__dict__.update(new.__dict__)
    return settings
