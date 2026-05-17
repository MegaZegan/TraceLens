from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


def parse_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    event_type: str
    source: str
    src_ip: str = ""
    dst_ip: str = ""
    user: str = ""
    domain: str = ""
    action: str = ""
    port: int = 0
    bytes_out: int = 0
    raw: dict[str, Any] | None = None


@dataclass(frozen=True)
class Finding:
    title: str
    severity: str
    risk: int
    summary: str
    evidence: tuple[str, ...]
    entities: dict[str, str]

    def sort_key(self) -> tuple[int, int, str]:
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        return (rank.get(self.severity, 0), self.risk, self.title)
