"""Prüft ein im Portal bearbeitetes Patch-Playbook, bevor es gespeichert wird.

Drei Stufen: YAML und Aufbau, Jinja-Ausdrücke, zuletzt `ansible-playbook --syntax-check`. Dazu Schutzregeln: Das
Playbook soll nur auf dem Zielsystem arbeiten, nicht im Worker. Dort liegen der Patch-Schlüssel und der Schlüssel für die
gespeicherten Zugangsdaten. Die Regeln fangen Versehen ab, sie sind keine Sandbox gegen einen böswilligen Owner.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import jinja2
import yaml
from jinja2 import nodes as jn

from .progress import VM_LIST_TASK, VM_SUSPEND_TASK

MAX_BYTES = 256 * 1024

PLAY_KEYS = {"name", "hosts", "gather_facts", "gather_subset", "gather_timeout", "become", "become_user",
             "become_method", "vars", "tasks", "pre_tasks", "post_tasks", "handlers", "any_errors_fatal",
             "environment", "module_defaults", "tags", "ignore_errors", "force_handlers", "no_log", "timeout",
             "check_mode", "diff", "max_fail_percentage"}
TASK_LISTS = ("tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always")
# Führen Schritte im Worker statt auf dem Zielsystem aus oder ändern die Verbindung
TASK_KEYS_DENIED = {"delegate_to", "delegate_facts", "local_action", "action", "connection", "remote_user", "port"}
MODULES_DENIED = {"add_host", "include_vars", "include_tasks", "import_tasks", "include_role", "import_role",
                  "import_playbook", "include", "script", "template", "fetch"}
# Lesen ohne remote_src Dateien aus dem Worker
MODULES_REMOTE_SRC = {"copy", "assemble", "unarchive"}
LOOPS_ALLOWED = {"with_items", "with_dict", "with_sequence", "with_nested", "with_together", "with_subelements",
                 "with_indexed_items", "with_flattened", "with_list"}
# Werte dieser Schlüssel sind Jinja-Ausdrücke auch ohne {{ }}
EXPRESSION_KEYS = {"when", "changed_when", "failed_when", "until", "that", "var", "break_when"}
LOOKUPS = {"lookup", "query", "q"}

# Rückmeldungen, die das Portal auswertet (set_stats am Ende des Playbooks)
REPORTED = {
    "pp_changed": "ob Updates eingespielt wurden",
    "pp_reboot_needed": "ob ein Neustart nötig ist",
    "pp_rebooted": "ob neu gestartet wurde",
    "pp_new_failed_units": "neu ausgefallene Dienste",
    "pp_source_errors": "nicht erreichbare Fremdquellen",
    "pp_vms_suspended": "suspendierte VMs",
    "pp_fw_closed": "ob die Firewall wieder geschlossen ist",
}
# Vorgaben des Portals, die das Playbook umsetzen muss, damit die Einstellung am System etwas bewirkt
INPUTS = {
    "pp_scope": "Umfang (nur Sicherheitsupdates oder alle)",
    "pp_security_packages": "Liste der Sicherheitsupdates",
    "pp_reboot_policy": "Neustart-Regel",
    "pp_min_free_mb": "Mindestens freier Speicher",
    "pp_hooks": "Zusatzschritte (Firewall, VMware)",
}

_jinja = jinja2.Environment(extensions=["jinja2.ext.do", "jinja2.ext.loopcontrols"])


@dataclass
class Problem:
    text: str
    line: int | None = None


@dataclass
class CheckResult:
    errors: list[Problem] = field(default_factory=list)
    warnings: list[Problem] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def normalize(text: str) -> str:
    """Browser senden CRLF. Einheitliche Zeilenenden, damit Prüfsumme und Vergleich stimmen."""
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    return text + "\n" if text.strip() else ""


def _line(node) -> int:
    return node.start_mark.line + 1


def _short(module: str) -> str:
    return re.sub(r"^ansible\.(builtin|legacy)\.", "", module)


def _items(node):
    """(Schlüssel, Schlüsselknoten, Wertknoten) einer Zuordnung, `<<` wird aufgelöst."""
    for k, v in node.value:
        if k.tag == "tag:yaml.org,2002:merge":
            for m in (v.value if isinstance(v, yaml.SequenceNode) else [v]):
                if isinstance(m, yaml.MappingNode):
                    yield from _items(m)
        elif isinstance(k, yaml.ScalarNode):
            yield k.value, k, v


def _scalars(node, seen=None):
    seen = set() if seen is None else seen
    if id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, yaml.ScalarNode):
        yield node.value
    elif isinstance(node, yaml.SequenceNode):
        for n in node.value:
            yield from _scalars(n, seen)
    elif isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            yield from _scalars(k, seen)
            yield from _scalars(v, seen)


class _Checker:
    def __init__(self):
        self.res = CheckResult()
        self.used: set[str] = set()  # pp_-Variablen, die in Werten vorkommen
        self.stats: set[str] = set()
        self.task_names: set[str] = set()
        self._seen: set = set()

    def err(self, node, text: str) -> None:
        self.res.errors.append(Problem(text, _line(node)))

    # ---- alle Knoten: Tags, ansible_-Variablen, Jinja ----
    def walk(self, node, expr: bool = False) -> None:
        if (id(node), expr) in self._seen:
            return
        self._seen.add((id(node), expr))
        if node.tag.startswith("!") and node.tag != "!unsafe":
            self.err(node, f"Das YAML-Tag {node.tag} wird hier nicht unterstützt.")
        if isinstance(node, yaml.ScalarNode):
            if node.tag != "!unsafe":
                self.jinja(node, expr)
        elif isinstance(node, yaml.SequenceNode):
            for n in node.value:
                self.walk(n, expr)
        elif isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                key = k.value if isinstance(k, yaml.ScalarNode) else ""
                if key.startswith("ansible_"):
                    self.err(k, f"„{key}“ darf nicht gesetzt werden. Verbindung und Anmeldung gibt das Portal vor.")
                self.walk(k)
                self.walk(v, key in EXPRESSION_KEYS)

    def jinja(self, node, expr: bool) -> None:
        text = node.value
        self.used.update(re.findall(r"\bpp_\w+", text))
        if "{{" not in text and "{%" not in text and "{#" not in text:
            if not expr or not text.strip():
                return
            text = "{{ " + text + " }}"
        try:
            tree = _jinja.parse(text)
        except jinja2.TemplateSyntaxError as exc:
            # Bei Blöcken (|) beginnt der Text erst in der Zeile nach dem Schlüssel
            line = _line(node) + (exc.lineno - 1 if node.style in ("|", ">") else -1) + 1
            self.res.errors.append(Problem(f"Fehler im Ausdruck: {exc.message}", line))
            return
        if any(n.name in LOOKUPS for n in tree.find_all(jn.Name)):
            self.err(node, "lookup/query liest Daten im Worker statt auf dem Zielsystem und ist nicht erlaubt.")
        if any(True for _ in tree.find_all((jn.Include, jn.Import, jn.FromImport, jn.Extends))):
            self.err(node, "Jinja-Includes sind nicht erlaubt.")

    # ---- Aufbau ----
    def play(self, node) -> None:
        if not isinstance(node, yaml.MappingNode):
            return self.err(node, "Jeder Eintrag auf oberster Ebene muss ein Play sein (name, hosts, tasks).")
        keys = {k: v for k, _, v in _items(node)}
        for k, kn, _ in _items(node):
            if _short(k) not in PLAY_KEYS:
                self.err(kn, f"„{k}“ ist im Play nicht erlaubt.")
        hosts = keys.get("hosts")
        if not isinstance(hosts, yaml.ScalarNode) or hosts.value != "ziel":
            self.err(hosts or node, "„hosts“ muss „ziel“ sein. Das Portal patcht pro Lauf genau ein System.")
        for k in TASK_LISTS:
            if k in keys:
                self.tasks(keys[k])

    def tasks(self, node) -> None:
        if not isinstance(node, yaml.SequenceNode):
            if not (isinstance(node, yaml.ScalarNode) and node.value in ("", "~", "null")):
                self.err(node, "Hier wird eine Liste von Schritten erwartet.")
            return
        for t in node.value:
            if isinstance(t, yaml.MappingNode):
                self.task(t)
            else:
                self.err(t, "Ein Schritt muss mit „- name: …“ beginnen.")

    def task(self, node) -> None:
        keys = {k: v for k, _, v in _items(node)}
        name = keys.get("name")
        if isinstance(name, yaml.ScalarNode):
            self.task_names.add(name.value)
        for k, kn, v in _items(node):
            mod = _short(k)
            if k in TASK_KEYS_DENIED:
                self.err(kn, f"„{k}“ ist nicht erlaubt: Schritte laufen nur auf dem Zielsystem.")
            elif k.startswith("with_") and k not in LOOPS_ALLOWED:
                self.err(kn, f"„{k}“ liest Daten im Worker und ist nicht erlaubt.")
            elif mod in MODULES_DENIED:
                self.err(kn, f"Das Modul „{mod}“ ist nicht erlaubt: Es liest oder schreibt Dateien im Worker.")
            elif mod in MODULES_REMOTE_SRC:
                self.remote_src(kn, mod, v, keys.get("args"))
            elif mod == "set_stats" and isinstance(v, yaml.MappingNode):
                for sk, _, sv in _items(v):
                    if sk == "data" and isinstance(sv, yaml.MappingNode):
                        self.stats.update(x for x, _, _ in _items(sv))
        if "block" in keys:
            for k in ("block", "rescue", "always"):
                if k in keys:
                    self.tasks(keys[k])
            return
        if any("pp_vm_password" in s for s in _scalars(node)):
            nl = keys.get("no_log")
            if not isinstance(nl, yaml.ScalarNode) or nl.value.lower() not in ("true", "yes", "on"):
                self.err(node, "Ein Schritt mit pp_vm_password braucht „no_log: true“.")
            if "environment" in keys and any("pp_vm_password" in s for s in _scalars(keys["environment"])):
                self.err(keys["environment"], "pp_vm_password darf nicht in „environment“ stehen: sudo schreibt "
                                              "Umgebungsvariablen ins Journal des Systems.")

    def remote_src(self, kn, mod: str, value, args) -> None:
        opts = {}
        for part in (value, args):
            if isinstance(part, yaml.MappingNode):
                opts.update({k: v for k, _, v in _items(part)})
        if not isinstance(value, yaml.MappingNode) and not opts:
            return self.err(kn, f"„{mod}“ bitte mit eingerückten Parametern schreiben, nicht in einer Zeile.")
        flag = opts.get("remote_src")
        remote = isinstance(flag, yaml.ScalarNode) and flag.value.lower() in ("true", "yes", "on")
        if "src" in opts and not remote:
            self.err(kn, f"„{mod}“ mit „src“ braucht „remote_src: true“, sonst käme die Datei aus dem Worker.")
        elif isinstance(value, yaml.ScalarNode) and value.value.strip():
            self.err(kn, f"„{mod}“ bitte mit eingerückten Parametern schreiben, nicht in einer Zeile.")


def check_static(text: str) -> CheckResult:
    c = _Checker()
    if not text.strip():
        c.res.errors.append(Problem("Das Playbook ist leer."))
        return c.res
    if len(text.encode()) > MAX_BYTES:
        c.res.errors.append(Problem("Das Playbook ist größer als 256 KB."))
        return c.res
    try:
        root = yaml.compose(text, yaml.SafeLoader)
        if not isinstance(root, yaml.SequenceNode) or not root.value:
            c.res.errors.append(Problem("Das Playbook muss eine Liste von Plays sein (beginnt mit „- name: …“).", 1))
            return c.res
        c.walk(root)
        for play in root.value:
            c.play(play)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        c.res.errors.append(Problem(f"YAML-Fehler: {getattr(exc, 'problem', None) or exc}",
                                    mark.line + 1 if mark else None))
        return c.res
    except RecursionError:
        c.res.errors.append(Problem("Das Playbook ist zu tief verschachtelt oder verweist auf sich selbst."))
        return c.res
    warn = c.res.warnings
    for var, label in INPUTS.items():
        if var not in c.used:
            warn.append(Problem(f"{var} wird nicht mehr verwendet. Die Einstellung „{label}“ hat damit keine Wirkung."))
    for var, label in REPORTED.items():
        if var not in c.stats:
            warn.append(Problem(f"{var} wird nicht mehr an das Portal gemeldet ({label}). Ergebnis und Mail sind dann unvollständig."))
    if {VM_LIST_TASK, VM_SUSPEND_TASK} - c.task_names:
        warn.append(Problem(f"Die Schritte „{VM_LIST_TASK}“ und „{VM_SUSPEND_TASK}“ fehlen oder heißen anders. "
                            "Der Fortschritt pro VM wird dann nicht angezeigt."))
    c.res.errors.sort(key=lambda p: p.line or 0)
    return c.res


def syntax_check(text: str, timeout: int = 60) -> str:
    """`ansible-playbook --syntax-check` ohne Geheimnisse in der Umgebung. Rückgabe: Fehlertext oder ''."""
    with tempfile.TemporaryDirectory(prefix="ansible-check-") as tmp:
        path = Path(tmp) / "patch.yml"
        path.write_text(text, encoding="utf-8")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp, "LC_ALL": "C.UTF-8",
               "ANSIBLE_HOME": f"{tmp}/.ansible", "ANSIBLE_LOCAL_TEMP": f"{tmp}/.ansible/tmp", "ANSIBLE_NOCOLOR": "1",
               "ANSIBLE_DEPRECATION_WARNINGS": "False", "PYTHONWARNINGS": "ignore"}
        try:
            r = subprocess.run([sys.executable, "-m", "ansible.cli.playbook", "--syntax-check", "-i", "ziel,", str(path)],
                               cwd=tmp, env=env, capture_output=True, text=True, timeout=timeout,
                               stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return f"Die Ansible-Prüfung wurde nach {timeout} s abgebrochen."
        except OSError as exc:
            return f"Die Ansible-Prüfung konnte nicht gestartet werden: {exc}"
        if r.returncode == 0:
            return ""
        return ((r.stderr or r.stdout).replace(str(path), "patch.yml").strip() or f"Rückgabewert {r.returncode}")[:4000]


def check(text: str) -> CheckResult:
    res = check_static(text)
    if res.ok:
        out = syntax_check(text)
        if out:
            m = re.search(r"patch\.yml:(\d+)|line (\d+)", out)
            res.errors.append(Problem("Ansible meldet: " + out, int(m.group(1) or m.group(2)) if m else None))
    return res
