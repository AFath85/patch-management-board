import base64
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import audit
from app.crypto import CryptoError, LocalKeyWrapper, build_aad, seal, unseal
from app.guacamole import decrypt_payload, encrypt_payload
from app.priority import base_priority, system_priority
from app.scanner import debver
from app.scanner.enrich import parse_nvd, summarize_osv
from app.scanner.linux import (parse_apt_simulate, parse_dnf_check_update, parse_dnf_updateinfo_cves,
                               parse_dpkg_query, parse_os_release, detect_family, split_nevra, ScanResult)

FIX = Path(__file__).parent / "fixtures"


def test_crypto_roundtrip_and_aad_binding():
    w = LocalKeyWrapper(base64.b64encode(b"a" * 32).decode())
    aad = build_aad("oid-1", 5, "ssh")
    s = seal(w, {"password": "geheim"}, aad)
    assert b"geheim" not in s.ciphertext
    assert unseal(w, s, aad) == {"password": "geheim"}
    with pytest.raises(CryptoError):
        unseal(w, s, build_aad("oid-2", 5, "ssh"))  # anderer User
    with pytest.raises(CryptoError):
        unseal(w, s, build_aad("oid-1", 6, "ssh"))  # anderes System


def test_crypto_rejects_bad_master_key():
    with pytest.raises(CryptoError):
        LocalKeyWrapper(base64.b64encode(b"short").decode())


def test_guacamole_payload_roundtrip():
    key = bytes.fromhex("4c0b569e4c96df157eee1b65dd0e4d41")
    payload = {"username": "anna", "expires": 1, "connections": {"x": {"protocol": "ssh", "parameters": {}}}}
    tok = encrypt_payload(payload, key)
    assert decrypt_payload(tok, key) == payload


def test_guacamole_matches_reference_script(tmp_path):
    """Vergleich mit dem offiziellen encrypt-json.sh-Verfahren (openssl)."""
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl fehlt")
    key = "4c0b569e4c96df157eee1b65dd0e4d41"
    payload = {"username": "anna", "expires": 1}
    data = json.dumps(payload, separators=(",", ":")).encode()
    f = tmp_path / "p.json"
    f.write_bytes(data)
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-mac", "HMAC", "-macopt", f"hexkey:{key}", "-binary", str(f)],
                         capture_output=True, check=True).stdout
    enc = subprocess.run(["openssl", "enc", "-aes-128-cbc", "-K", key, "-iv", "0" * 32, "-nosalt", "-a", "-A"],
                         input=sig + data, capture_output=True, check=True).stdout.decode().strip()
    assert encrypt_payload(payload, bytes.fromhex(key)) == enc


@pytest.mark.parametrize("cvss,epss,kev,vendor,expected", [
    (5.0, 0.0, True, "", "kritisch"),
    (9.8, 0.2, False, "", "kritisch"),
    (9.8, 0.01, False, "", "hoch"),
    (5.0, 0.15, False, "", "hoch"),
    (7.0, 0.0, False, "", "hoch"),
    (6.9, 0.0, False, "", "mittel"),
    (3.9, 0.0, False, "", "niedrig"),
    (None, None, False, "Important", "hoch"),
    (None, None, False, "", "mittel"),
])
def test_priority(cvss, epss, kev, vendor, expected):
    assert base_priority(cvss, epss, kev, vendor) == expected


def test_priority_bump():
    assert system_priority("hoch", True, "normal") == "kritisch"
    assert system_priority("mittel", False, "sehr_hoch") == "hoch"
    assert system_priority("kritisch", True, "sehr_hoch") == "kritisch"
    assert system_priority("niedrig", False, "hoch") == "niedrig"


def test_debver_compare():
    assert debver.compare("1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u2") > 0
    assert debver.compare("1.0~rc1", "1.0") < 0
    assert debver.compare("1:1.0", "2.0") > 0
    assert debver.compare("3.0.11-1~deb12u2", "3.0.11-1~deb12u2") == 0
    assert debver.compare("2.36-9+deb12u10", "2.36-9+deb12u9") > 0
    assert debver.compare("1.2.3a", "1.2.3") > 0


def test_rpm_compare():
    assert debver.compare_rpm("1:3.0.7-25.el9", "1:3.0.7-24.el9") > 0
    assert debver.compare_rpm("3.0.7-24.el9_3", "3.0.7-24.el9") > 0


APT = """NOTE: This is only a simulation!
Inst openssh-client [1:9.2p1-2+deb12u2] (1:9.2p1-2+deb12u3 Debian-Security:12/stable-security [amd64]) []
Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian:12.5/stable [amd64])
Inst linux-image-6.1.0-21-amd64 (6.1.90-1 Debian-Security:12/stable-security [amd64])
Conf openssh-client (1:9.2p1-2+deb12u3 Debian-Security:12/stable-security [amd64])
"""


def test_parse_apt():
    ups = parse_apt_simulate(APT)
    assert [u.package for u in ups] == ["openssh-client", "libssl3"]
    assert ups[0].is_security and not ups[1].is_security
    assert ups[0].installed_version == "1:9.2p1-2+deb12u2"
    assert ups[0].available_version == "1:9.2p1-2+deb12u3"


def test_parse_dpkg_query():
    out = parse_dpkg_query("openssh-client\topenssh\t1:9.2p1-2+deb12u2\nlibc6\t\t2.36-9\nfoo\tbar (1.0-1)\t1.0-1+b1\n")
    assert out["openssh-client"] == ("openssh", "1:9.2p1-2+deb12u2")
    assert out["libc6"] == ("libc6", "2.36-9")
    assert out["foo"] == ("bar", "1.0-1+b1")


def test_parse_dnf():
    cves = parse_dnf_updateinfo_cves(
        "CVE-2024-6387 Important/Sec. openssh-8.7p1-38.el9_4.1.x86_64\n"
        "CVE-2023-5678 Moderate/Sec.  openssl-1:3.0.7-25.el9_3.x86_64\n")
    assert cves[0].package == "openssh" and cves[0].severity == "Important"
    assert cves[1].fixed_version == "1:3.0.7-25.el9_3"
    upd = parse_dnf_check_update("\nopenssh.x86_64   8.7p1-38.el9_4.1   baseos\nkernel.x86_64  5.14.0-427.el9  baseos\n")
    assert upd[0] == ("openssh", "8.7p1-38.el9_4.1", "baseos")
    assert split_nevra("python3-libs-3.9.18-3.el9.x86_64") == ("python3-libs", "3.9.18-3.el9")


def test_os_release_and_ecosystem():
    osr = parse_os_release('PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu\nID_LIKE=debian\n')
    assert detect_family(osr) == "debian"
    r = ScanResult(os_id="ubuntu", os_version="22.04", os_name="Ubuntu 22.04.4 LTS")
    assert r.osv_ecosystem == "Ubuntu:22.04:LTS"
    assert ScanResult(os_id="debian", os_version="12").osv_ecosystem == "Debian:12"
    assert detect_family({"ID": "rocky", "ID_LIKE": "rhel centos fedora"}) == "rhel"


def test_summarize_osv_real_records():
    deb = summarize_osv(json.loads((FIX / "osv_debian.json").read_text()))
    assert deb["cves"] == ["CVE-2024-6387"]
    assert deb["fixed"]["Debian:12"]["openssh"] == "1:9.2p1-2+deb12u3"
    assert deb["score"] == 8.1
    ubu = summarize_osv(json.loads((FIX / "osv_ubuntu.json").read_text()))
    assert ubu["fixed"]["Ubuntu:22.04:LTS"]["openssh"] == "1:8.9p1-3ubuntu0.10"
    assert ubu["vendor_severity"] == "high"


def test_parse_nvd():
    cve = {"descriptions": [{"lang": "en", "value": "desc"}], "metrics": {"cvssMetricV31": [
        {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/X"}},
        {"source": "cna@x", "type": "Secondary", "cvssData": {"baseScore": 8.1, "vectorString": "CVSS:3.1/Y"}}]}}
    score, vec, src, desc = parse_nvd(cve)
    assert score == 8.1 and vec == "CVSS:3.1/Y" and "cna@x" in src and desc == "desc"


def test_audit_chain_detects_tampering(db):
    from app.models import AuditEvent
    for i in range(3):
        audit.log_event(db, "note", actor="anna", details={"text": f"n{i}"})
    ok, n, bad = audit.verify_chain(db)
    assert ok and n == 3
    ev = db.get(AuditEvent, 2)
    ev.details = json.dumps({"text": "manipuliert"})
    db.commit()
    ok, n, bad = audit.verify_chain(db)
    assert not ok and bad == 2
