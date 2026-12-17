from datetime import datetime, timedelta, timezone

from app.mailer import build_daily_report
from app.models import Finding, System, Vulnerability, ScanRun
from app.scanner import runner
from app.scanner.linux import PackageUpdate, ScanResult


def _result(with_update=True):
    r = ScanResult(os_id="debian", os_version="12", os_name="Debian GNU/Linux 12 (bookworm)", family="debian",
                   kernel="6.1.0-21-amd64", host_key_fingerprint="SHA256:abc", reboot_required=True)
    if with_update:
        r.updates = [PackageUpdate("openssh-server", "1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3", "openssh", True),
                     PackageUpdate("openssh-client", "1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3", "openssh", True)]
    return r


def _patch_network(monkeypatch, kev=True):
    def fake_querybatch(client, queries):
        assert queries == [{"package": {"name": "openssh", "ecosystem": "Debian:12"}, "version": "1:9.2p1-2+deb12u2"}]
        return [[{"id": "DEBIAN-CVE-2024-6387", "modified": "x"}, {"id": "DEBIAN-CVE-2099-1", "modified": "x"}]]

    def fake_details(db, refs):
        return {
            "DEBIAN-CVE-2024-6387": {"id": "DEBIAN-CVE-2024-6387", "cves": ["CVE-2024-6387"],
                                     "fixed": {"Debian:12": {"openssh": "1:9.2p1-2+deb12u3"}},
                                     "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 8.1,
                                     "vendor_severity": "", "summary": "regreSSHion"},
            # Fix erst in neuerer Version als verfügbar -> darf nicht als Finding erscheinen
            "DEBIAN-CVE-2099-1": {"id": "DEBIAN-CVE-2099-1", "cves": ["CVE-2099-1"],
                                  "fixed": {"Debian:12": {"openssh": "1:9.2p1-2+deb12u9"}},
                                  "vector": "", "score": None, "vendor_severity": "", "summary": ""},
        }

    def fake_enrich(db, cve_ids, log_lines):
        for v in db.query(Vulnerability).filter(Vulnerability.cve_id.in_(cve_ids)):
            v.epss, v.kev = 0.4, kev

    class DummyClient:
        def __enter__(self): return self
        def __exit__(self, *a): return False

    monkeypatch.setattr(runner, "osv_querybatch", fake_querybatch)
    monkeypatch.setattr(runner, "osv_details", fake_details)
    monkeypatch.setattr(runner, "enrich_vulnerabilities", fake_enrich)
    monkeypatch.setattr(runner, "http_client", lambda: DummyClient())


def test_scan_creates_and_resolves_findings(db, monkeypatch):
    _patch_network(monkeypatch)
    s = System(name="srv-web01", address="10.0.0.1", os_family="linux", scan_enabled=True)
    off = System(name="srv-off", address="10.0.0.2", os_family="linux", scan_enabled=False)
    db.add_all([s, off])
    db.commit()

    run = runner.run_scan(db, scan_fn=lambda targets: {t["id"]: _result() for t in targets})
    assert run.status == "ok" and run.systems_ok == 1 and run.findings_new == 1
    f = db.query(Finding).one()
    assert f.cve_id == "CVE-2024-6387" and f.package == "openssh"
    assert f.priority == "kritisch"  # KEV
    assert f.due_at is not None and f.kev_alert_sent
    db.refresh(s)
    assert s.ssh_host_key_fingerprint == "SHA256:abc" and s.reboot_required and len(s.updates) == 2

    subject, html, has = build_daily_report(db, run)
    assert "KEV" in subject and "CVE-2024-6387" in html and has

    run2 = runner.run_scan(db, scan_fn=lambda targets: {t["id"]: _result(False) for t in targets})
    assert run2.findings_resolved == 1
    db.refresh(f)
    assert f.resolved_at is not None
    db.refresh(s)
    assert s.updates == []


def test_scan_failure_is_reported(db, monkeypatch):
    _patch_network(monkeypatch)
    s = System(name="srv-x", address="10.0.0.9", os_family="linux")
    db.add(s)
    db.commit()
    run = runner.run_scan(db, scan_fn=lambda t: {x["id"]: RuntimeError("Verbindung abgelehnt") for x in t})
    assert run.status == "fehler"
    db.refresh(s)
    assert s.last_scan_status == "fehler"
    subject, html, _ = build_daily_report(db, run)
    assert "nicht gescannt" in subject and "Verbindung abgelehnt" in html


def test_priority_without_kev(db, monkeypatch):
    _patch_network(monkeypatch, kev=False)
    s = System(name="srv-y", address="10.0.0.3", os_family="linux", internet_exposed=False)
    db.add(s)
    db.commit()
    runner.run_scan(db, scan_fn=lambda t: {x["id"]: _result() for x in t})
    f = db.query(Finding).one()
    assert f.priority == "hoch"  # CVSS 8.1, EPSS 0.4 -> hoch (nicht >= 9)
