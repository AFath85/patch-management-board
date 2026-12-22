"""Agentenloser Linux-Scan per SSH mit dem technischen Scan-Konto.

Unterstützt (MVP): Debian, Ubuntu und Derivate (apt) sowie RHEL, Rocky, Alma, CentOS Stream, Oracle Linux,
Fedora mit dnf 4 (dnf updateinfo). Andere Distributionen werden als "nicht unterstützt" gemeldet.
"""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field

import asyncssh


class ScanError(Exception):
    pass


class HostKeyMismatch(ScanError):
    pass


@dataclass
class PackageUpdate:
    package: str
    installed_version: str
    available_version: str
    source_package: str = ""
    is_security: bool = False
    origin: str = ""


@dataclass
class VendorCve:
    """CVE, die der Paketmanager selbst einem verfügbaren Update zuordnet (RHEL-Familie)."""
    cve_id: str
    package: str
    fixed_version: str
    severity: str
    advisory: str = ""


@dataclass
class ScanResult:
    os_id: str = ""
    os_like: str = ""
    os_name: str = ""
    os_version: str = ""
    os_codename: str = ""
    kernel: str = ""
    family: str = ""  # debian | rhel | unbekannt
    reboot_required: bool = False
    updates: list[PackageUpdate] = field(default_factory=list)
    installed: dict[str, tuple[str, str]] = field(default_factory=dict)  # paket -> (quellpaket, version)
    vendor_cves: list[VendorCve] = field(default_factory=list)
    host_key_fingerprint: str = ""
    apt_history: str = ""  # Rohtext aus /var/log/apt/history.log*
    host_tz: str = ""  # Zeitzone des Systems: IANA-Name (z. B. Europe/Berlin) oder Offset wie +0100
    rpm_packages: list[tuple[str, str, int]] = field(default_factory=list)  # (name, version, installtime)
    warnings: list[str] = field(default_factory=list)

    @property
    def osv_ecosystem(self) -> str | None:
        if self.os_id == "debian" and self.os_version:
            return f"Debian:{self.os_version.split('.')[0]}"
        if self.os_id == "ubuntu" and self.os_version:
            return f"Ubuntu:{self.os_version}:LTS" if "LTS" in self.os_name else f"Ubuntu:{self.os_version}"
        return None


# ---------- Parser (rein funktional, testbar) ----------

def parse_os_release(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line or line.startswith("#"):
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def detect_family(osr: dict[str, str]) -> str:
    ids = {osr.get("ID", "").lower(), *osr.get("ID_LIKE", "").lower().split()}
    if ids & {"debian", "ubuntu"}:
        return "debian"
    if ids & {"rhel", "fedora", "centos", "rocky", "almalinux", "ol"}:
        return "rhel"
    return "unbekannt"


_inst_re = re.compile(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.*?)\)(?: \[.*\])?$")


def parse_apt_simulate(text: str) -> list[PackageUpdate]:
    """Liest die Ausgabe von `apt-get -s dist-upgrade`."""
    result = []
    for line in text.splitlines():
        m = _inst_re.match(line.strip())
        if not m:
            continue
        pkg, old, new, origin = m.group(1), m.group(2) or "", m.group(3), m.group(4)
        if not old:
            continue  # neu installiertes Paket (Abhängigkeit), kein Update
        result.append(PackageUpdate(
            package=pkg, installed_version=old, available_version=new,
            is_security="security" in origin.lower(), origin=origin.split("[")[0].strip(),
        ))
    return result


def parse_dpkg_query(text: str) -> dict[str, tuple[str, str]]:
    """`dpkg-query -W -f='${Package}\\t${Source}\\t${Version}\\n'` -> {paket: (quellpaket, version)}"""
    out = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        pkg, src, ver = parts
        src = src.split(" ")[0] if src else pkg
        out[pkg] = (src or pkg, ver)
    return out


def split_nevra(nevra: str) -> tuple[str, str]:
    """openssl-1:3.0.7-24.el9.x86_64 -> ("openssl", "1:3.0.7-24.el9")"""
    s = nevra.strip()
    if "." in s:
        base, arch = s.rsplit(".", 1)
        if arch in {"x86_64", "noarch", "aarch64", "i686", "ppc64le", "s390x", "src"}:
            s = base
    try:
        name, ver, rel = s.rsplit("-", 2)
    except ValueError:
        return s, ""
    return name, f"{ver}-{rel}"


def parse_dnf_updateinfo_cves(text: str) -> list[VendorCve]:
    """`dnf -q updateinfo list --with-cve` (dnf 4): CVE-2023-1234 Important/Sec. openssl-1:3.0.7-24.el9.x86_64"""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or not parts[0].startswith("CVE-"):
            continue
        sev = parts[1].split("/")[0]
        name, ver = split_nevra(parts[-1])
        out.append(VendorCve(cve_id=parts[0], package=name, fixed_version=ver, severity=sev))
    return out


def parse_dnf_check_update(text: str) -> list[tuple[str, str, str]]:
    """`dnf -q check-update` -> [(name, version, repo)]"""
    out = []
    for line in text.splitlines():
        if not line.strip() or line.startswith((" ", "Obsoleting", "Security:", "Last metadata")):
            if line.startswith("Obsoleting"):
                break
            continue
        parts = line.split()
        if len(parts) != 3:
            continue
        name = parts[0].rsplit(".", 1)[0]
        out.append((name, parts[1], parts[2]))
    return out


def parse_rpm_qa(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "\t" in line:
            n, v = line.split("\t", 2)[:2]
            v = v.replace("(none):", "")
            out[n] = v[2:] if v.startswith("0:") else v
    return out


def parse_host_tz(text: str) -> str:
    """Ausgabe von `readlink -f /etc/localtime; date +%z` -> IANA-Name oder Offset (+HHMM)."""
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    for line in lines:
        if "/zoneinfo/" in line:
            name = line.split("/zoneinfo/", 1)[1]
            name = name.removeprefix("posix/").removeprefix("right/")
            if name:
                return name
    for line in lines:
        if re.fullmatch(r"[+-]\d{4}", line):
            return line
    return ""


# ---------- SSH ----------

async def _run(conn: asyncssh.SSHClientConnection, cmd: str, check: bool = False, timeout: int = 300) -> tuple[int, str, str]:
    res = await asyncio.wait_for(conn.run(cmd, check=False), timeout=timeout)
    rc = res.exit_status if res.exit_status is not None else -1
    if check and rc != 0:
        raise ScanError(f"Befehl fehlgeschlagen ({rc}): {cmd}\n{(res.stderr or '')[:500]}")
    return rc, str(res.stdout or ""), str(res.stderr or "")


async def scan_host(address: str, port: int, username: str, key_path: str, expected_fingerprint: str = "",
                    use_sudo: bool = True, refresh_index: bool = True, timeout: int = 600,
                    full_history: bool = False) -> ScanResult:
    try:
        key = asyncssh.read_private_key(key_path)
    except Exception as exc:  # noqa: BLE001
        raise ScanError(f"Scan-Schlüssel {key_path} nicht lesbar: {exc}") from exc

    try:
        # Hostschlüssel wird per Trust-on-first-use geprüft (siehe unten), nicht per known_hosts-Datei.
        conn = await asyncio.wait_for(asyncssh.connect(
            address, port=port, username=username, client_keys=[key], known_hosts=None,
            agent_path=None, password=None, kbdint_auth=False,
        ), timeout=30)
    except Exception as exc:  # noqa: BLE001
        raise ScanError(f"SSH-Verbindung zu {address}:{port} fehlgeschlagen: {exc}") from exc

    async with conn:
        hk = conn.get_server_host_key()
        fp = hk.get_fingerprint("sha256") if hk else ""
        if expected_fingerprint and fp != expected_fingerprint:
            raise HostKeyMismatch(
                f"SSH-Hostschlüssel von {address} hat sich geändert (erwartet {expected_fingerprint}, erhalten {fp}). "
                "Scan abgebrochen. Nach Prüfung im Portal zurücksetzen.")
        r = ScanResult(host_key_fingerprint=fp)
        sudo = "sudo -n " if use_sudo else ""

        _, out, _ = await _run(conn, "cat /etc/os-release", check=True)
        osr = parse_os_release(out)
        r.os_id = osr.get("ID", "").lower()
        r.os_like = osr.get("ID_LIKE", "").lower()
        r.os_name = osr.get("PRETTY_NAME", osr.get("NAME", ""))
        r.os_version = osr.get("VERSION_ID", "")
        r.os_codename = osr.get("VERSION_CODENAME", "")
        r.family = detect_family(osr)
        _, out, _ = await _run(conn, "uname -r")
        r.kernel = out.strip()

        if r.family == "debian":
            if refresh_index:
                rc, _, err = await _run(conn, f"{sudo}apt-get update -qq", timeout=timeout)
                if rc != 0:
                    r.warnings.append(f"apt-get update fehlgeschlagen (sudo-Regel prüfen): {err.strip()[:300]}")
            _, out, _ = await _run(conn, "LC_ALL=C apt-get -s -o Debug::NoLocking=1 dist-upgrade", check=True, timeout=timeout)
            r.updates = parse_apt_simulate(out)
            _, out, _ = await _run(conn, "dpkg-query -W -f='${Package}\\t${Source}\\t${Version}\\n'", check=True)
            r.installed = parse_dpkg_query(out)
            for u in r.updates:
                u.source_package = r.installed.get(u.package, (u.package, ""))[0]
            rc, _, _ = await _run(conn, "test -f /var/run/reboot-required")
            r.reboot_required = rc == 0
            # Patch-Historie. Beim ersten Mal auch ältere, rotierte Dateien.
            pattern = "/var/log/apt/history.log.*.gz" if full_history else "/var/log/apt/history.log.1.gz"
            rc, out, _ = await _run(conn, "cat /var/log/apt/history.log 2>/dev/null; "
                                          f"for f in {pattern}; do [ -r \"$f\" ] && zcat \"$f\"; done; true")
            r.apt_history = out
            # Zeitzone des Systems, damit die lokalen Zeitstempel der apt-Historie richtig umgerechnet werden
            _, out, _ = await _run(conn, "readlink -f /etc/localtime 2>/dev/null; date +%z")
            r.host_tz = parse_host_tz(out)
            if not out.strip():
                r.warnings.append("apt-Historie (/var/log/apt/history.log) leer oder nicht lesbar. Falls nicht lesbar: "
                                  "Scan-Konto in die Gruppe adm aufnehmen (usermod -aG adm patchscan).")

        elif r.family == "rhel":
            refresh = "--refresh " if refresh_index else ""
            rc, out, err = await _run(conn, f"LC_ALL=C {sudo}dnf -q {refresh}check-update", timeout=timeout)
            if rc not in (0, 100):
                raise ScanError(f"dnf check-update fehlgeschlagen ({rc}): {err.strip()[:300]}")
            available = parse_dnf_check_update(out)
            _, out, _ = await _run(conn, "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{INSTALLTIME}\\n'",
                                   check=True)
            installed = parse_rpm_qa(out)
            from .history import parse_rpm_list
            r.rpm_packages = parse_rpm_list(out)
            r.installed = {n: (n, v) for n, v in installed.items()}
            rc, out, err = await _run(conn, f"LC_ALL=C {sudo}dnf -q updateinfo list --with-cve --available", timeout=timeout)
            if rc != 0:
                r.warnings.append(f"dnf updateinfo fehlgeschlagen: {err.strip()[:300]}")
            r.vendor_cves = parse_dnf_updateinfo_cves(out)
            sec_pkgs = {v.package for v in r.vendor_cves}
            r.updates = [PackageUpdate(package=n, installed_version=installed.get(n, ""), available_version=v,
                                       source_package=n, is_security=n in sec_pkgs, origin=repo)
                         for n, v, repo in available]
            # needs-restarting -r: Exit-Code 1 = Neustart nötig
            _, out, _ = await _run(conn, f"{sudo}needs-restarting -r >/dev/null 2>&1; echo $?")
            r.reboot_required = out.strip() == "1"
        else:
            raise ScanError(f"Distribution '{r.os_name or r.os_id}' wird im MVP nicht unterstützt.")
        return r

