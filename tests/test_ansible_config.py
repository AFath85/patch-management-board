"""Ansible-Konfiguration im Portal: Rechte, Prüfung, Versionen und Wirkung auf Patchläufe."""
import json
import re

import pytest

from app.config import settings
from app.models import AnsibleConfigVersion, AuditEvent, PatchRun, System
from app.patching import ansible_config as cfg, executor, playbook as pb, service
from app.patching.executor import ExecResult
from conftest import login

KW = {"actor": "anna@x"}


def custom(marker="Eigener Schritt"):
    return cfg.shipped().replace("- name: Paketverwaltung merken", f"- name: {marker}", 1)


def errors(tasks: str, head: str = "- hosts: ziel\n") -> str:
    return " | ".join(p.text for p in pb.check_static(head + "  tasks:\n" + tasks).errors)


def _run(db, trigger="manuell", name="s1"):
    s = db.query(System).filter_by(name=name).first()
    if not s:
        s = System(name=name, address="10.0.0.5", os_family="linux", ssh_host_key_fingerprint="SHA256:abc")
        db.add(s)
        db.flush()
    run = PatchRun(system_id=s.id, trigger=trigger)
    db.add(run)
    db.commit()
    return run


def _execute(db, monkeypatch, run, ok=True):
    got = {}

    def fake(a, p, k, extravars, **kw):
        got.update(kw, vars=extravars)
        return ExecResult(ok=ok, log="", stats={})
    monkeypatch.setattr(service, "run_playbook", fake)
    service.execute_run(db, run, host_key_fn=lambda *a: "x", scan_fn=lambda: None, mail_fn=lambda *a: None)
    return got


def test_shipped_playbook_passes_all_checks():
    text = cfg.shipped()
    assert pb.normalize(text) == text and pb.normalize(text.replace("\n", "\r\n")) == text
    res = pb.check(text)
    assert res.errors == [] and res.warnings == []


@pytest.mark.parametrize("task,part", [
    ("    - command: id\n      delegate_to: localhost\n", "delegate_to"),
    ("    - local_action: command id\n", "local_action"),
    ("    - block:\n        - command: id\n          connection: local\n", "connection"),
    ("    - command: id\n      vars: {ansible_connection: local}\n", "ansible_connection"),
    ("    - set_fact: {\"ansible_\\x68ost\": 1.2.3.4}\n", "ansible_host"),
    ("    - debug: {msg: \"{{ lookup('file', '/run/secrets/patch_ssh_key') }}\"}\n", "lookup"),
    ("    - debug: {var: \"query('env', 'X')\"}\n", "lookup"),
    ("    - shell: |\n        {% set l = lookup %}{{ l('env', 'X') }}\n", "lookup"),
    ("    - debug: {msg: \"{{ item }}\"}\n      with_file: [/etc/passwd]\n", "with_file"),
    ("    - ansible.builtin.template: {src: a, dest: b}\n", "template"),
    ("    - copy: {src: /run/secrets/patch_ssh_key, dest: /x}\n", "remote_src"),
    ("    - copy: src=/run/secrets/patch_ssh_key dest=/x\n", "eingerückten"),
    ("    - copy:\n      args: {src: /a, dest: /x}\n", "remote_src"),
    ("    - command: id\n      when: a ==\n", "Ausdruck"),
    ("    - shell: echo {{ pp_vm_password }}\n", "no_log"),
    ("    - shell: id\n      no_log: true\n      environment: {P: \"{{ pp_vm_password }}\"}\n", "Journal"),
])
def test_forbidden_or_broken_steps(task, part):
    assert part in errors(task)


def test_allowed_steps_and_structure():
    assert errors("    - copy: {content: hallo, dest: /etc/motd}\n    - copy: {src: /a, dest: /b, remote_src: true}\n"
                  "    - shell: 'q() { echo 1; }; q'\n    - command: id\n      with_items: [1]\n") == ""
    assert "ziel" in errors("    - command: id\n", "- hosts: all\n")
    assert "connection" in errors("    - command: id\n", "- hosts: ziel\n  connection: local\n")
    assert pb.check_static("").errors and pb.check_static("a: 1").errors
    broken = pb.check_static("- hosts: ziel\n  tasks: [\n")
    assert broken.errors[0].line
    assert pb.check_static("- &a\n  hosts: ziel\n  tasks: *a\n").errors  # Selbstbezug darf nicht hängen


def test_ansible_syntax_error_has_line():
    res = pb.check("- hosts: ziel\n  tasks:\n    - name: x\n      gibt.es.nicht: {}\n")
    assert not res.ok and res.errors[0].line == 3


def test_missing_portal_variables_are_warnings():
    res = pb.check("- hosts: ziel\n  tasks:\n    - command: id\n")
    assert res.ok and any("pp_reboot_policy" in w.text for w in res.warnings)


def test_versions_and_settings(db):
    assert cfg.effective(db).version is None
    form = {"min_free_mb": "900"}
    v1 = cfg.save(db, expected_id=0, comment="mehr Platz", own_settings=cfg.parse_settings(form), actor_kw=KW)
    assert json.loads(v1.settings) == {"min_free_mb": 900} and v1.playbook == ""
    with pytest.raises(cfg.ConfigError, match="jemand anderem"):
        cfg.save(db, expected_id=0, comment="x", playbook=custom(), actor_kw=KW)
    v2 = cfg.save(db, expected_id=v1.id, comment="Schritt", playbook=custom(), actor_kw=KW)
    assert cfg.values(v2)["min_free_mb"] == 900  # Einstellungen bleiben beim Ändern des Playbooks erhalten
    assert cfg.save(db, expected_id=v2.id, comment="x", playbook=custom(), actor_kw=KW) is None
    v3 = cfg.save(db, expected_id=v2.id, comment="zurück", playbook=cfg.shipped(), actor_kw=KW)
    assert v3.playbook == ""  # Inhalt wie ausgeliefert: folgt wieder Portal-Updates
    ev = db.query(AuditEvent).filter_by(action="ansible.update").order_by(AuditEvent.id).all()
    assert len(ev) == 3 and json.loads(ev[0].details)["min_free_mb"] == {"alt": 500, "neu": 900}


@pytest.mark.parametrize("form", [
    {"min_free_mb": "viel"}, {"min_free_mb": "1"}, {"timeout_seconds": "600"}, {"suspend_vm_timeout": "3000"},
    {"distro_source_pattern": "("}, {"distro_source_pattern": "{{ x }}"}])
def test_settings_validation(form):
    with pytest.raises(cfg.ConfigError):
        cfg.parse_settings(form)


def test_settings_default_and_env_stay_linked(monkeypatch):
    assert cfg.parse_settings({"min_free_mb": "500", "timeout_seconds": ""}) == {}


def test_automation_waits_for_successful_manual_run(db, monkeypatch):
    v = cfg.save(db, expected_id=0, comment="neu", playbook=custom(), actor_kw=KW,
                 own_settings={"timeout_seconds": 8000, "min_free_mb": 700})
    auto = _run(db, "automatisch")
    got = _execute(db, monkeypatch, auto)
    assert got["playbook"] == cfg.shipped() and "noch nicht erprobt" in auto.log
    assert got["timeout"] == 8000 and got["vars"]["pp_min_free_mb"] == 700  # Einstellungen gelten sofort
    assert got["vars"]["pp_fw_failsafe_seconds"] == 8600
    assert auto.config_version_id is None and auto.playbook_sha256 == cfg.sha(cfg.shipped())
    assert not cfg.is_proven(db, v)  # ein automatischer Lauf erprobt nichts

    failed = _run(db)
    assert _execute(db, monkeypatch, failed, ok=False)["playbook"] == custom()
    assert failed.status == "fehler" and not cfg.is_proven(db, v)

    good = _run(db)
    _execute(db, monkeypatch, good)
    assert good.config_version_id == v.id and cfg.is_proven(db, v)
    assert _execute(db, monkeypatch, _run(db, "automatisch"))["playbook"] == custom()

    # noch eine Änderung: Automatik bleibt bei der letzten erprobten Version, nicht beim ausgelieferten Playbook
    cfg.save(db, expected_id=v.id, comment="neuer", playbook=custom("Noch neuer"), actor_kw=KW)
    assert cfg.effective(db, "automatisch").version.id == v.id


def test_custom_playbook_really_runs(db, monkeypatch, tmp_path):
    (tmp_path / "key").write_text("x")
    monkeypatch.setattr(settings, "patch_ssh_key_path", str(tmp_path / "key"))
    monkeypatch.setattr(settings, "patch_work_dir", str(tmp_path / "work"))
    text = ("- hosts: ziel\n  gather_facts: false\n  tasks:\n    - name: Eigener Schritt\n      ansible.builtin.command: echo grüße\n"
            "    - ansible.builtin.set_stats: {data: {pp_changed: true}}\n")
    assert pb.check(text).ok
    res = executor.run_playbook("127.0.0.1", 22, "", {"ansible_connection": "local"}, playbook=text)
    assert res.ok and "Eigener Schritt" in res.log and res.stats["pp_changed"] is True


def test_portal_update_marks_custom_playbook_outdated(db, monkeypatch, tmp_path):
    v = cfg.save(db, expected_id=0, comment="neu", playbook=custom(), actor_kw=KW)
    assert not cfg.is_outdated(v)
    new = tmp_path / "patch.yml"
    new.write_text(cfg.shipped() + "# neu\n")
    mine = custom()
    monkeypatch.setattr(executor, "PLAYBOOK", new)
    assert cfg.is_outdated(v) and cfg.effective(db).playbook == mine  # eigene Fassung überlebt das Update
    v2 = cfg.save(db, expected_id=v.id, comment="weiter", playbook=mine + "# x\n", actor_kw=KW)
    assert cfg.is_outdated(v2)
    v3 = cfg.save(db, expected_id=v2.id, comment="abgeglichen", base_sha256=cfg.sha(cfg.shipped()), actor_kw=KW)
    assert not cfg.is_outdated(v3)


@pytest.mark.parametrize("role", ["Portal.Reader", "Portal.Admin"])
def test_only_owner_may_view_or_change(client, db, role):
    v = cfg.save(db, expected_id=0, comment="neu", playbook=custom(), actor_kw=KW)
    tok = login(client, role)
    assert 'href="/ansible"' not in client.get("/").text
    for url in ("/ansible", "/ansible/playbook", f"/ansible/versions/{v.id}"):
        assert client.get(url).status_code == 403
    for url in ("/ansible/settings", "/ansible/playbook", "/ansible/restore"):
        r = client.post(url, data={"csrf_token": tok, "action": "save", "comment": "x", "playbook": "x", "base_id": v.id,
                                   "version_id": 0, "confirm": "on"}, follow_redirects=False)
        assert r.status_code == 403
    assert db.query(AnsibleConfigVersion).count() == 1


def test_web_edit_check_save_restore(client, db):
    tok = login(client)
    page = client.get("/ansible")
    assert page.status_code == 200 and "Paketverwaltung merken" in page.text and 'href="/ansible"' in page.text
    text = client.get("/ansible/playbook").text
    assert "Patchlauf mit Aufräumen" in text

    def post(**kw):
        return client.post("/ansible/playbook", data={"csrf_token": tok, "base_id": 0, "comment": "Test",
                           "playbook": custom().replace("\n", "\r\n"), **kw}, follow_redirects=False)
    assert post(csrf_token="falsch", action="save").status_code == 400
    r = post(action="check")
    assert "Prüfung bestanden" in r.text and "Eigener Schritt" in r.text and db.query(AnsibleConfigVersion).count() == 0
    r = post(action="save", playbook="- hosts: all\n  tasks: [</textarea><script>")
    assert r.status_code == 400 and "Nicht gespeichert" in r.text and "<script>\n" not in r.text
    assert "&lt;/textarea&gt;&lt;script&gt;" in r.text  # Eingabe bleibt erhalten, maskiert
    assert "Bitte kurz angeben" in post(action="save", comment="").text
    assert post(action="save").status_code == 303
    v = cfg.latest(db)
    assert v.playbook == custom() and v.created_by == "anna@dev.local"
    r = post(action="save", playbook=custom("Anderer"))
    assert r.status_code == 400 and "jemand anderem" in r.text and "Anderer" in r.text
    assert "noch nicht erprobt" in client.get("/ansible").text

    r = client.post("/ansible/settings", data={"csrf_token": tok, "base_id": v.id, "comment": "x", "min_free_mb": "abc"})
    assert r.status_code == 400 and 'value="abc"' in r.text
    r = client.post("/ansible/settings", data={"csrf_token": tok, "base_id": v.id, "comment": "x", "min_free_mb": "800"})
    assert "Version 2 gespeichert" in r.text
    assert "wiederherstellen" in client.get("/ansible/versions/1").text
    r = client.post("/ansible/restore", data={"csrf_token": tok, "version_id": 0, "base_id": 2, "confirm": "on"})
    db.expire_all()
    cur = cfg.latest(db)
    assert "als Version 3" in r.text and cur.playbook == "" and cfg.values(cur)["min_free_mb"] == 800
    client.post("/ansible/restore", data={"csrf_token": tok, "version_id": 1, "base_id": 3, "confirm": "on"})
    db.expire_all()
    assert cfg.latest(db).playbook == custom() and cfg.values(cfg.latest(db))["min_free_mb"] == 500
    assert "Ansible-Konfiguration geändert" in client.get("/audit").text
