from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Iterable

from .models import Event, parse_time


ALIASES = {
    "timestamp": ("timestamp", "time", "@timestamp"),
    "event_type": ("event_type", "event", "type"),
    "source": ("source", "log_source", "dataset"),
    "src_ip": ("src_ip", "source_ip", "client_ip"),
    "dst_ip": ("dst_ip", "destination_ip", "server_ip"),
    "user": ("user", "username", "principal"),
    "domain": ("domain", "query", "fqdn"),
    "action": ("action", "status", "outcome"),
    "port": ("port", "dst_port", "destination_port"),
    "bytes_out": ("bytes_out", "egress_bytes", "sent_bytes"),
}


def load_events(paths: Iterable[str | Path]) -> list[Event]:
    events: list[Event] = []
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_dir():
            events.extend(load_events(sorted(path.rglob("*"))))
        elif path.suffix.lower() == ".jsonl":
            events.extend(_load_jsonl(path))
        elif path.suffix.lower() == ".csv":
            events.extend(_load_csv(path))
    return sorted(events, key=lambda event: event.timestamp)


def normalize(record: dict[str, Any], fallback_source: str) -> Event:
    return Event(
        timestamp=parse_time(_first(record, "timestamp")),
        event_type=str(_first(record, "event_type", "unknown")).lower(),
        source=str(_first(record, "source", fallback_source)),
        src_ip=str(_first(record, "src_ip", "")),
        dst_ip=str(_first(record, "dst_ip", "")),
        user=str(_first(record, "user", "")),
        domain=str(_first(record, "domain", "")).lower(),
        action=str(_first(record, "action", "")).lower(),
        port=_to_int(_first(record, "port", 0)),
        bytes_out=_to_int(_first(record, "bytes_out", 0)),
        raw=record,
    )


def _load_jsonl(path: Path) -> list[Event]:
    output: list[Event] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                output.append(normalize(json.loads(line), path.stem))
    return output


def _load_csv(path: Path) -> list[Event]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return [normalize(dict(row), path.stem) for row in csv.DictReader(handle)]


def _first(record: dict[str, Any], key: str, default: Any = None) -> Any:
    for name in ALIASES[key]:
        value = record.get(name)
        if value not in (None, ""):
            return value
    return default


def _to_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0
