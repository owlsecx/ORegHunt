from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

_EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)

def filetime_to_dt(ft: int) -> Optional[datetime]:
    """Windows FILETIME: steps of 100 ns since 1601."""
    if not ft or ft <= 0 or ft >= 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        return _EPOCH_1601 + timedelta(microseconds=ft // 10)
    except (OverflowError, ValueError):
        return None

def filetime_str(ft: int) -> str:
    dt = filetime_to_dt(ft)
    if dt is None or dt.year < 1980 or dt.year > 2200:
        return ""
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")

def dt_to_filetime(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = dt - _EPOCH_1601
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10

def parse_user_date(s: str, end: bool = False) -> Optional[datetime]:
    """UTC; end: a day without a time counts to its last second. Raises ValueError."""
    s = (s or "").strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            found = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        return found + timedelta(days=1, microseconds=-1) if end and fmt == "%Y-%m-%d" else found
    raise ValueError(f"no date: {s!r} (use YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)")
