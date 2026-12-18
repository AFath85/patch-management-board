"""Wartungsfenster: nächsten erlaubten Termin berechnen (unter Berücksichtigung von Sperrzeiten)."""
from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from .models import ChangeFreeze, MaintenanceWindow


def parse_hhmm(value: str) -> time:
    try:
        h, m = value.strip().split(":")
        return time(int(h), int(m))
    except (ValueError, AttributeError):
        raise ValueError("Startzeit bitte als HH:MM angeben.")


def in_freeze(day: date, freezes: list[ChangeFreeze]) -> ChangeFreeze | None:
    for f in freezes:
        if f.start_date <= day <= f.end_date:
            return f
    return None


def occurrences(window: MaintenanceWindow, after: datetime, tz: ZoneInfo, freezes: list[ChangeFreeze] | None = None,
                limit: int = 1, horizon_days: int = 400) -> list[tuple[datetime, datetime]]:
    """Die nächsten `limit` Fenster (Start, Ende) als UTC, die nach `after` enden.

    Ein bereits laufendes Fenster zählt mit. Fenster, deren Starttag in einer Sperrzeit liegt, entfallen.
    """
    freezes = freezes or []
    if not window.active or not window.weekday_list:
        return []
    start_t = parse_hhmm(window.start_time)
    dur = timedelta(minutes=max(1, window.duration_minutes))
    after = after if after.tzinfo else after.replace(tzinfo=timezone.utc)
    local_after = after.astimezone(tz)
    out: list[tuple[datetime, datetime]] = []
    day = local_after.date() - timedelta(days=1)  # ein über Mitternacht laufendes Fenster von gestern erfassen
    for _ in range(horizon_days + 2):
        if day.weekday() in window.weekday_list and not in_freeze(day, freezes):
            start = datetime.combine(day, start_t, tzinfo=tz)
            end = start + dur
            if end > after:
                out.append((start.astimezone(timezone.utc), end.astimezone(timezone.utc)))
                if len(out) >= limit:
                    break
        day += timedelta(days=1)
    return out


def next_window(window: MaintenanceWindow | None, after: datetime, tz: ZoneInfo,
                freezes: list[ChangeFreeze] | None = None) -> tuple[datetime, datetime] | None:
    if window is None:
        return None
    occ = occurrences(window, after, tz, freezes, limit=1)
    return occ[0] if occ else None


def describe(window: MaintenanceWindow) -> str:
    from .models import WEEKDAYS
    days = window.weekday_list
    if days == list(range(7)):
        d = "täglich"
    elif days == list(range(5)):
        d = "Mo–Fr"
    else:
        d = ", ".join(WEEKDAYS[i] for i in days) or "keine Tage"
    h, m = divmod(window.duration_minutes, 60)
    dur = f"{h} h {m} min" if h and m else (f"{h} h" if h else f"{m} min")
    return f"{d} {window.start_time} Uhr, {dur}"
