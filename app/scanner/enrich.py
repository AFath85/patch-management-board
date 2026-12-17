"""CVE-Zuordnung und Anreicherung aus öffentlichen Quellen.

- OSV.dev (Distro-Advisories von Debian und Ubuntu): welche CVEs ein verfügbares Update behebt
- CISA KEV: aktiv ausgenutzte Schwachstellen
- FIRST EPSS: Ausnutzungswahrscheinlichkeit
- NVD API 2.0: CVSS, falls das Advisory keine Bewertung liefert
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from datetime import date, datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..models import OsvCache, Vulnerability

log = logging.getLogger(__name__)

OSV_QUERYBATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "patchportal/0.1 (internes Patchmanagement)"

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def http_client(timeout: float = 60.0) -> httpx.Client:
    return httpx.Client(timeout=timeout, headers={"User-Agent": USER_AGENT}, follow_redirects=True)


def cvss_from_vector(vector: str) -> float | None:
    try:
        if vector.startswith("CVSS:4"):
            from cvss import CVSS4
            return float(CVSS4(vector).base_score)
        if vector.startswith("CVSS:3"):
            from cvss import CVSS3
            return float(CVSS3(vector).scores()[0])
        from cvss import CVSS2
        return float(CVSS2(vector).scores()[0])
    except Exception:  # noqa: BLE001
        return None


# ---------- OSV ----------

def summarize_osv(rec: dict) -> dict:
    """Reduziert einen OSV-Eintrag auf das Nötige (für Cache und Zuordnung)."""
    ids = [rec.get("id", "")] + rec.get("aliases", []) + rec.get("upstream", [])
    cves = sorted({m for s in ids for m in CVE_RE.findall(s or "")})
    fixed: dict[str, dict[str, str]] = {}
    vendor_sev = ""
    for aff in rec.get("affected", []):
        pkg = aff.get("package", {})
        eco, name = pkg.get("ecosystem", ""), pkg.get("name", "")
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    fixed.setdefault(eco, {})[name] = ev["fixed"]
        es = aff.get("ecosystem_specific") or {}
        urg = es.get("urgency") or es.get("severity")
        if isinstance(urg, str) and urg not in ("not yet assigned", "unimportant") and not vendor_sev:
            vendor_sev = urg.rstrip("*")
    vector, score = "", None
    for sev in rec.get("severity", []) or []:
        t, s = sev.get("type", ""), sev.get("score", "")
        if t.startswith("CVSS") and s:
            sc = cvss_from_vector(s)
            # CNA-Bewertung bevorzugen, sonst die höchste
            if sc is not None and (score is None or sev.get("source") == "CNA" or sc > score):
                vector, score = s, sc
        elif t == "Ubuntu" and s:
            vendor_sev = s
    return {
        "id": rec.get("id", ""),
        "cves": cves,
        "fixed": fixed,
        "vector": vector,
        "score": score,
        "vendor_severity": vendor_sev,
        "summary": (rec.get("summary") or rec.get("details") or "")[:500],
    }


def osv_querybatch(client: httpx.Client, queries: list[dict]) -> list[list[dict]]:
    """Gibt pro Abfrage die Liste [{id, modified}] zurück (inkl. Folgeseiten)."""
    results: list[list[dict]] = [[] for _ in queries]
    for start in range(0, len(queries), 500):
        chunk = queries[start:start + 500]
        resp = client.post(OSV_QUERYBATCH, json={"queries": chunk})
        resp.raise_for_status()
        for i, res in enumerate(resp.json().get("results", [])):
            results[start + i].extend(res.get("vulns", []) or [])
            token = res.get("next_page_token")
            while token:
                q = dict(chunk[i], page_token=token)
                r2 = client.post(OSV_QUERYBATCH, json={"queries": [q]})
                r2.raise_for_status()
                res2 = r2.json()["results"][0]
                results[start + i].extend(res2.get("vulns", []) or [])
                token = res2.get("next_page_token")
    return results


async def _fetch_osv_details(ids: list[str]) -> dict[str, dict]:
    sem = asyncio.Semaphore(8)
    out: dict[str, dict] = {}
    async with httpx.AsyncClient(timeout=60, headers={"User-Agent": USER_AGENT}) as client:
        async def one(vid: str):
            async with sem:
                try:
                    r = await client.get(OSV_VULN.format(id=vid))
                    r.raise_for_status()
                    out[vid] = summarize_osv(r.json())
                except Exception as exc:  # noqa: BLE001
                    log.warning("OSV-Eintrag %s nicht abrufbar: %s", vid, exc)
        await asyncio.gather(*(one(v) for v in ids))
    return out


def osv_details(db: Session, refs: dict[str, str]) -> dict[str, dict]:
    """refs: {osv_id: modified}. Nutzt den Cache, lädt nur Neues bzw. Geändertes nach."""
    result: dict[str, dict] = {}
    missing: list[str] = []
    cached = {c.osv_id: c for c in db.execute(select(OsvCache).where(OsvCache.osv_id.in_(list(refs)))).scalars()} if refs else {}
    for vid, modified in refs.items():
        c = cached.get(vid)
        if c and (not modified or c.modified >= modified):
            result[vid] = json.loads(c.payload)
        else:
            missing.append(vid)
    if missing:
        fetched = asyncio.run(_fetch_osv_details(missing))
        for vid, summ in fetched.items():
            c = cached.get(vid) or OsvCache(osv_id=vid)
            c.modified = refs.get(vid, "")
            c.payload = json.dumps(summ)
            c.fetched_at = datetime.now(timezone.utc)
            db.merge(c)
            result[vid] = summ
        db.flush()
    return result


# ---------- KEV / EPSS / NVD ----------

def fetch_kev(client: httpx.Client) -> dict[str, dict]:
    last_exc: Exception | None = None
    for url in KEV_URLS:
        try:
            r = client.get(url)
            r.raise_for_status()
            return {v["cveID"]: v for v in r.json().get("vulnerabilities", [])}
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            log.warning("KEV-Abruf von %s fehlgeschlagen: %s", url, exc)
    raise RuntimeError(f"KEV-Katalog nicht abrufbar: {last_exc}")


def apply_kev(db: Session, kev: dict[str, dict], cve_ids: list[str] | None = None) -> list[str]:
    """Setzt KEV-Kennzeichen. Gibt CVE-IDs zurück, die neu als KEV markiert wurden."""
    newly: list[str] = []
    q = select(Vulnerability)
    if cve_ids is not None:
        q = q.where(Vulnerability.cve_id.in_(cve_ids))
    for v in db.execute(q).scalars():
        entry = kev.get(v.cve_id)
        if entry and not v.kev:
            newly.append(v.cve_id)
        v.kev = bool(entry)
        if entry:
            try:
                v.kev_date_added = date.fromisoformat(entry.get("dateAdded", ""))
            except ValueError:
                pass
            v.kev_ransomware = entry.get("knownRansomwareCampaignUse", "")
    db.flush()
    return newly


def fetch_epss(client: httpx.Client, cve_ids: list[str]) -> dict[str, tuple[float, float]]:
    out: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cve_ids), 100):
        chunk = cve_ids[i:i + 100]
        r = client.get(EPSS_URL, params={"cve": ",".join(chunk)})
        r.raise_for_status()
        for row in r.json().get("data", []):
            out[row["cve"]] = (float(row.get("epss", 0)), float(row.get("percentile", 0)))
    return out


def parse_nvd(cve_json: dict) -> tuple[float | None, str, str, str]:
    """Liefert (Score, Vektor, Quelle, Beschreibung) aus einem NVD-2.0-cve-Objekt."""
    metrics = cve_json.get("metrics", {})
    best = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        # CNA (Secondary) bevorzugen, sonst Primary (NVD)
        entries = sorted(entries, key=lambda e: 0 if e.get("type") == "Secondary" else 1)
        e = entries[0]
        data = e.get("cvssData", {})
        best = (data.get("baseScore"), data.get("vectorString", ""), f"NVD/{e.get('source', '')}"[:50])
        break
    desc = next((d["value"] for d in cve_json.get("descriptions", []) if d.get("lang") == "en"), "")
    if best:
        return float(best[0]) if best[0] is not None else None, best[1], best[2], desc
    return None, "", "", desc


def fetch_nvd(client: httpx.Client, cve_id: str) -> tuple[float | None, str, str, str] | None:
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    r = client.get(NVD_URL, params={"cveId": cve_id}, headers=headers)
    if r.status_code in (403, 429):
        raise RuntimeError("NVD-Ratenlimit erreicht")
    r.raise_for_status()
    vulns = r.json().get("vulnerabilities", [])
    if not vulns:
        return None
    return parse_nvd(vulns[0]["cve"])


def enrich_vulnerabilities(db: Session, cve_ids: list[str], log_lines: list[str]) -> None:
    """KEV, EPSS und (falls nötig) NVD für die angegebenen CVEs aktualisieren."""
    if not cve_ids:
        return
    with http_client() as client:
        try:
            apply_kev(db, fetch_kev(client), cve_ids)
        except Exception as exc:  # noqa: BLE001
            log_lines.append(f"WARNUNG: {exc}")
        try:
            epss = fetch_epss(client, cve_ids)
            for v in db.execute(select(Vulnerability).where(Vulnerability.cve_id.in_(cve_ids))).scalars():
                if v.cve_id in epss:
                    v.epss, v.epss_percentile = epss[v.cve_id]
        except Exception as exc:  # noqa: BLE001
            log_lines.append(f"WARNUNG: EPSS nicht abrufbar: {exc}")

        # NVD nur für CVEs ohne Score, höchstens alle 7 Tage je CVE, begrenzt pro Lauf
        cutoff = datetime.now(timezone.utc) - timedelta(days=7)
        todo = [v for v in db.execute(select(Vulnerability).where(Vulnerability.cve_id.in_(cve_ids))).scalars()
                if v.cvss_score is None and (v.nvd_checked_at is None or _aware(v.nvd_checked_at) < cutoff)]
        delay = 0.7 if settings.nvd_api_key else 6.5
        done = 0
        for v in todo[: settings.nvd_max_lookups_per_run]:
            try:
                res = fetch_nvd(client, v.cve_id)
            except Exception as exc:  # noqa: BLE001
                log_lines.append(f"WARNUNG: NVD-Abfrage abgebrochen: {exc}")
                break
            v.nvd_checked_at = datetime.now(timezone.utc)
            if res:
                score, vector, source, desc = res
                if score is not None:
                    v.cvss_score, v.cvss_vector, v.cvss_source = score, vector, source
                if desc and not v.summary:
                    v.summary = desc[:2000]
            done += 1
            db.flush()
            time.sleep(delay)
        if len(todo) > done:
            log_lines.append(f"Hinweis: {len(todo) - done} CVEs ohne CVSS werden in späteren Läufen bei der NVD nachgeschlagen.")


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
