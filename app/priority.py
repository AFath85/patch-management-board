"""Priorisierung nach Konzept (Annahmen, an die eigene Patch-Richtlinie anzupassen).

Kritisch: CVE im CISA-KEV-Katalog, oder CVSS >= 9,0 und EPSS >= 0,1     -> Frist 72 h
Hoch:     CVSS >= 7,0 oder EPSS >= 0,1                                  -> Frist 7 Tage
Mittel:   CVSS 4,0 bis 6,9                                               -> Frist 30 Tage
Niedrig:  CVSS < 4,0                                                     -> nächstes Wartungsfenster
Zuschlag: System aus dem Internet erreichbar oder Schutzbedarf "sehr hoch" -> eine Stufe höher (einmalig).
Ohne CVSS wird die Hersteller-Einstufung genutzt; ohne beides gilt "mittel" (Annahme).
"""
from __future__ import annotations

from datetime import datetime, timedelta

from .config import settings
from .models import PRIORITIES

EPSS_THRESHOLD = 0.1

VENDOR_SEVERITY_SCORE = {
    "critical": 9.0, "kritisch": 9.0,
    "important": 7.5, "high": 7.5, "hoch": 7.5,
    "moderate": 5.0, "medium": 5.0, "mittel": 5.0,
    "low": 2.0, "negligible": 1.0, "niedrig": 1.0, "unimportant": 1.0,
}


def effective_score(cvss: float | None, vendor_severity: str | None) -> float | None:
    if cvss is not None:
        return cvss
    if vendor_severity:
        return VENDOR_SEVERITY_SCORE.get(vendor_severity.strip().lower())
    return None


def base_priority(cvss: float | None, epss: float | None, kev: bool, vendor_severity: str | None = None) -> str:
    score = effective_score(cvss, vendor_severity)
    epss = epss or 0.0
    if kev or (score is not None and score >= 9.0 and epss >= EPSS_THRESHOLD):
        return "kritisch"
    if (score is not None and score >= 7.0) or epss >= EPSS_THRESHOLD:
        return "hoch"
    if score is None or score >= 4.0:
        return "mittel"
    return "niedrig"


def bump(priority: str) -> str:
    idx = PRIORITIES.index(priority)
    return PRIORITIES[max(0, idx - 1)]


def system_priority(base: str, internet_exposed: bool, protection_need: str) -> str:
    if internet_exposed or protection_need == "sehr_hoch":
        return bump(base)
    return base


def due_date(priority: str, first_seen: datetime) -> datetime | None:
    hours = {
        "kritisch": settings.due_hours_critical,
        "hoch": settings.due_hours_high,
        "mittel": settings.due_hours_medium,
    }.get(priority)
    return first_seen + timedelta(hours=hours) if hours else None


def rank(priority: str) -> int:
    return PRIORITIES.index(priority) if priority in PRIORITIES else len(PRIORITIES)
