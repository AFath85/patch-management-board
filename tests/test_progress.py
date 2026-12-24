"""Live-Stand laufender Patchläufe: Worker-Seite (mit echtem Ansible, lokal) und Anzeige im Portal."""
import re
import time
from datetime import datetime, timedelta, timezone

from app.config import settings
from app.models import PatchRun, ScanRun, System
from app.patching import executor, service
from app.patching.progress import RunProgress, vm_name
from conftest import login

PW = "geheim-123"
PLAYBOOK = """
- hosts: ziel
  gather_facts: false
  tasks:
    - name: Laufende VMware-VMs auflisten
      ansible.builtin.command: printf '/vm/anna/win11.vmx\\n/vm/ben/debian 12.vmx\\n'
      register: pp_vms_found
    - name: Laufende VMware-VMs suspendieren
      ansible.builtin.command: "echo {{ pp_vm_password }}"
      loop: "{{ pp_vms_found.stdout_lines }}"
      no_log: true
    - name: Unvorsichtige Ausgabe
      ansible.builtin.debug:
        msg: "Passwort {{ pp_vm_password }}"
    - name: Alle Updates einspielen (apt)
      ansible.builtin.command: "true"
"""


def _run(db, **kw):
    s = System(name="hv-03", address="10.0.0.5", os_family="linux", ssh_host_key_fingerprint="SHA256:abc")
    db.add(s)
    db.flush()
    run = PatchRun(system_id=s.id, trigger="manuell", **kw)
    db.add(run)
    db.commit()
    return run


def test_vm_name():
    assert vm_name("/home/a/Windows 11/Windows 11.vmx") == "Windows 11"


def test_progress_with_real_ansible(db, monkeypatch, tmp_path):
    from app.patching.secrets import seal_vm_password
    (tmp_path / "p.yml").write_text(PLAYBOOK)
    (tmp_path / "key").write_text("x")
    monkeypatch.setattr(executor, "PLAYBOOK", tmp_path / "p.yml")
    monkeypatch.setattr(settings, "patch_ssh_key_path", str(tmp_path / "key"))
    monkeypatch.setattr(settings, "patch_work_dir", str(tmp_path / "work"))
    run = _run(db)
    run.system.patch_hooks = "vmware_suspend"
    run.system.vm_password_sealed = seal_vm_password(run.system_id, PW)
    db.commit()

    seen = []
    write = RunProgress._write

    def spy(self, **kw):
        write(self, **kw)
        r = db.get(PatchRun, run.id)
        seen.append((r.step, r.step_detail, r.step_done, r.step_total, r.log))
    monkeypatch.setattr(RunProgress, "_write", spy)
    real = executor.run_playbook
    monkeypatch.setattr(service, "run_playbook", lambda a, p, k, ev, **kw: real(
        a, p, k, {**ev, "ansible_connection": "local"}, **kw))

    done = service.execute_run(db, run, host_key_fn=lambda *a: "x\n", scan_fn=lambda: None, mail_fn=lambda *a: None)

    vm = [x for x in seen if x[0] == "Laufende VMware-VMs suspendieren"]
    assert [(x[2], x[3]) for x in vm] == [(0, 2), (1, 2), (2, 2)]
    assert vm[0][1].startswith("VM 1 von 2: win11, seit ") and vm[1][1].startswith("VM 2 von 2: debian 12, seit ")
    steps = [x[0] for x in seen]
    assert steps[0] == "Verbindung zum System prüfen" and "Ansible starten" in steps
    assert "Alle Updates einspielen (apt)" in steps and steps[-1].startswith("Nachscan")
    assert "TASK [Laufende VMware-VMs auflisten]" in vm[0][4]  # Protokoll schon während des Laufs gefüllt
    assert "Unvorsichtige Ausgabe" in done.log and "Passwort ***" in done.log
    assert all(PW not in " ".join(map(str, x)) for x in seen) and PW not in done.log
    db.expire_all()
    r = db.get(PatchRun, run.id)
    assert r.finished_at and (r.step, r.step_detail, r.step_total, r.step_started_at) == ("", "", 0, None)
    assert r.log.count("TASK [Laufende VMware-VMs auflisten]") == 1


def test_display_errors_never_stop_the_run(db, monkeypatch):
    run = _run(db)
    p = RunProgress(db, run.id, [])
    monkeypatch.setattr(db, "execute", lambda *a, **k: 1 / 0)
    p.step("egal")  # nur Log-Eintrag, keine Ausnahme


def test_recover_stale_keeps_log_and_names_last_step(db):
    run = _run(db, status="laeuft", step="Neustart", log="bisher")
    assert service.recover_stale(db) == 1
    db.refresh(run)
    assert "Letzter bekannter Schritt: Neustart." in run.summary
    assert run.step == "" and run.log == "bisher" and len(run.log_sha256) == 64


def test_live_pages(client, db):
    login(client, "Portal.Reader")
    assert "Im Moment läuft nichts" in client.get("/").text
    now = datetime.now(timezone.utc)
    run = _run(db, status="laeuft", started_at=now - timedelta(minutes=12), step="Laufende <VMs> suspendieren",
               step_detail="VM 4 von 13: win11", step_done=3, step_total=13,
               step_started_at=now - timedelta(minutes=8), log="TASK <b>")
    db.add(ScanRun(status="laeuft", trigger="alt", started_at=now - timedelta(days=1)))
    db.commit()
    for url in ("/", "/live/activity", f"/patch-runs/{run.id}", f"/live/patch-runs/{run.id}"):
        page = client.get(url).text
        assert "VM 4 von 13: win11" in page and 'max="13" value="3"' in page and "seit 8 min" in page, url
        assert "Laufende &lt;VMs&gt;" in page and "<VMs>" not in page
    assert "(alt)" not in client.get("/").text  # verwaister Scan
    page = client.get(f"/patch-runs/{run.id}").text
    assert "steht noch nicht fest" in page and "nicht nötig" not in page
    assert client.get(f"/live/patch-runs/{run.id}").headers["x-live-state"] == "laeuft"
    assert client.get("/live/patch-runs/999").status_code == 404
    run.status, run.finished_at = "ok", now
    db.commit()
    assert "data-live" not in client.get(f"/patch-runs/{run.id}").text
    assert re.search(r"Zuletzt beendet:.*erfolgreich", client.get("/live/activity").text, re.S)


def test_live_does_not_extend_session(client, db, monkeypatch):
    assert client.get("/live/activity").status_code == 401
    login(client, "Portal.Reader")
    assert "set-cookie" not in client.get("/live/activity").headers
    real = time.time
    monkeypatch.setattr("app.auth.time.time", lambda: real() + settings.session_idle_minutes * 60 + 60)
    assert client.get("/live/activity").status_code == 200  # Anzeige läuft weiter …
    assert client.get("/", follow_redirects=False).status_code == 303  # … Bedienung verlangt neue Anmeldung
    login(client, "Portal.Reader")
    monkeypatch.setattr("app.auth.time.time", lambda: real() + settings.session_max_hours * 3600 * 2)
    assert client.get("/live/activity").status_code == 401
