"""Seiten zum Ansehen und Ändern der Ansible-Konfiguration. Ausschließlich für Owner, auch das Lesen."""
from __future__ import annotations

import difflib

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import CurrentUser, require_owner, verify_csrf
from .config import settings
from .db import get_db
from .models import AnsibleConfigVersion
from .patching import ansible_config as cfg
from .patching import playbook as pb


def diff_lines(old: str, new: str) -> list[tuple[str, str]]:
    """Unterschiede als (Art, Zeile); Art: hunk | add | del | ctx."""
    out = []
    for ln in list(difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=3))[2:]:
        kind = {"@": "hunk", "+": "add", "-": "del"}.get(ln[:1], "ctx")
        out.append((kind, ln))
    return out


def build_router(render, flash, redirect, actor_kwargs) -> APIRouter:
    r = APIRouter(prefix="/ansible")

    def overview(request: Request, user: CurrentUser, db: Session, status_code: int = 200, **ctx):
        cur = cfg.latest(db)
        auto = cfg.effective(db, "automatisch")
        versions = list(db.execute(select(AnsibleConfigVersion).order_by(AnsibleConfigVersion.id.desc()).limit(50))
                        .scalars())
        shipped = cfg.shipped()
        return render(request, "ansible.html", user, status_code=status_code, cur=cur, own=bool(cur and cur.playbook),
                      playbook=cfg.playbook_of(cur), proven=cfg.is_proven(db, cur), auto=auto,
                      outdated=cfg.is_outdated(cur), versions=versions, fields=cfg.SETTINGS,
                      diff=diff_lines(shipped, cfg.playbook_of(cur)),
                      defaults={s.key: getattr(settings, s.attr) for s in cfg.SETTINGS},
                      proven_ids={v.id for v in versions if cfg.is_proven(db, v)}, conf=settings,
                      **{"values": cfg.values(cur), "error": "", "comment": "", **ctx})

    def edit_page(request: Request, user: CurrentUser, db: Session, text: str, status_code: int = 200, **ctx):
        cur = cfg.latest(db)
        return render(request, "ansible_edit.html", user, status_code=status_code, cur=cur, text=text,
                      outdated=cfg.is_outdated(cur),
                      **{"result": None, "diff": None, "error": "", "comment": "", "rebased": False,
                         "base_id": cur.id if cur else 0, **ctx})

    def get_version(db: Session, version_id: int) -> AnsibleConfigVersion:
        v = db.get(AnsibleConfigVersion, version_id)
        if not v:
            raise HTTPException(404, "Version nicht gefunden.")
        return v

    @r.get("")
    def view(request: Request, user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db)):
        return overview(request, user, db)

    # async, weil die Felder aus cfg.SETTINGS kommen; die Arbeit darin ist kurz
    @r.post("/settings")
    async def save_settings(request: Request, user: CurrentUser = Depends(require_owner),
                            db: Session = Depends(get_db), _=Depends(verify_csrf)):
        form = await request.form()
        base = str(form.get("base_id") or "0")
        try:
            v = cfg.save(db, expected_id=int(base) if base.isdigit() else -1, comment=str(form.get("comment") or ""),
                         own_settings=cfg.parse_settings(form), actor_kw=actor_kwargs(user, request),
                         action="Einstellungen")
        except cfg.ConfigError as exc:
            db.rollback()
            return overview(request, user, db, 400, error=str(exc), comment=str(form.get("comment") or ""),
                            values={s.key: form.get(s.key) or "" for s in cfg.SETTINGS})
        flash(request, f"Einstellungen als Version {v.id} gespeichert. Sie gelten ab dem nächsten Patchlauf."
              if v else "Keine Änderung, nichts gespeichert.")
        return redirect("/ansible")

    @r.get("/playbook")
    def edit(request: Request, user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db)):
        return edit_page(request, user, db, cfg.playbook_of(cfg.latest(db)))

    @r.post("/playbook")
    def save_playbook(request: Request, playbook: str = Form(""), comment: str = Form(""), base_id: int = Form(0),
                      action: str = Form("check"), rebased: str = Form(""),
                      user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db),
                      _=Depends(verify_csrf)):
        text = pb.normalize(playbook)
        ctx = {"comment": comment, "rebased": rebased == "on", "base_id": base_id}
        result = pb.check(text)
        if not result.ok or action != "save":
            return edit_page(request, user, db, text, 200 if result.ok else 400, result=result,
                             diff=diff_lines(cfg.playbook_of(cfg.latest(db)), text), **ctx)
        try:
            v = cfg.save(db, expected_id=base_id, comment=comment, playbook=text, action="Playbook",
                         base_sha256=cfg.sha(cfg.shipped()) if rebased == "on" else None,
                         actor_kw=actor_kwargs(user, request))
        except cfg.ConfigError as exc:
            db.rollback()
            return edit_page(request, user, db, text, 400, result=result, error=str(exc),
                             diff=diff_lines(cfg.playbook_of(cfg.latest(db)), text), **ctx)
        flash(request, f"Playbook als Version {v.id} gespeichert." if v else "Keine Änderung, nichts gespeichert.")
        return redirect("/ansible")

    @r.get("/versions/{version_id}")
    def version(version_id: int, request: Request, user: CurrentUser = Depends(require_owner),
                db: Session = Depends(get_db)):
        v = get_version(db, version_id)
        cur = cfg.latest(db)
        text = cfg.playbook_of(v)
        # Das ausgelieferte Playbook kann sich seitdem durch ein Portal-Update geändert haben
        return render(request, "ansible_version.html", user, v=v, cur=cur, playbook=text, fields=cfg.SETTINGS,
                      values=cfg.values(v), shipped_changed=not v.playbook and v.playbook_sha256 != cfg.sha(text),
                      diff=diff_lines(cfg.playbook_of(cur), text))

    @r.post("/restore")
    def restore(request: Request, version_id: int = Form(...), base_id: int = Form(0), confirm: str = Form(""),
                user: CurrentUser = Depends(require_owner), db: Session = Depends(get_db), _=Depends(verify_csrf)):
        """version_id 0 = ausgeliefertes Playbook, Einstellungen bleiben dabei unverändert."""
        if confirm != "on":
            raise HTTPException(400, "Bitte das Wiederherstellen bestätigen.")
        old = get_version(db, version_id) if version_id else None
        if old and old.playbook:
            result = pb.check(old.playbook)  # Regeln können seitdem strenger geworden sein
            if not result.ok:
                raise HTTPException(400, f"Version {old.id} besteht die Prüfung nicht mehr: {result.errors[0].text}")
        try:
            v = cfg.save(db, expected_id=base_id, playbook=old.playbook if old else "",
                         own_settings=cfg.overrides(old) if old else None,
                         base_sha256=old.base_sha256 if old and old.playbook else None,
                         comment=f"Version {old.id} wiederhergestellt" if old else "Ausgeliefertes Playbook wiederhergestellt",
                         action="Wiederherstellung", actor_kw=actor_kwargs(user, request))
        except cfg.ConfigError as exc:
            raise HTTPException(400, str(exc))
        flash(request, f"Wiederhergestellt als Version {v.id}." if v else "Dieser Stand gilt bereits, nichts geändert.")
        return redirect("/ansible")

    return r
